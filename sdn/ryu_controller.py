from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types, ipv4
import sys
import os
import time
from collections import defaultdict

# Add parent dir to path to import ml and database modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml import predict
from database import db_manager

class DDoSDetectionApp(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(DDoSDetectionApp, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        
        # Initialize database
        db_manager.init_db()
        
        # Flow statistics dictionary to mock CICIDS2017 features
        # format: {(src_ip, dst_ip): {'start_time': t, 'pkt_count': 0, 'byte_count': 0, ...}}
        self.flow_stats = defaultdict(lambda: {
            'start_time': time.time(),
            'tot_fwd_pkts': 0,
            'tot_bwd_pkts': 0, # Difficult to track accurately without bidirectional state, mocking
            'fwd_pkt_len_max': 0,
            'bwd_pkt_len_min': 0,
            'total_bytes': 0,
            'pkt_lengths': []
        })
        
        self.logger.info("Ryu Controller Initialized. ML Model loaded.")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Install table-miss flow entry
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS,
                                             actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    priority=priority, match=match,
                                    instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                    match=match, instructions=inst)
        datapath.send_msg(mod)

    def block_ip(self, datapath, ip_addr):
        """Injects a rule to drop all packets from the malicious IP"""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip_addr)
        
        # Empty actions means DROP in OpenFlow
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [])]
        
        # Priority 100 is higher than normal forwarding rules
        mod = parser.OFPFlowMod(datapath=datapath, priority=100,
                                match=match, instructions=inst)
        datapath.send_msg(mod)
        self.logger.warning(f"*** MITIGATION: Blocked IP {ip_addr} at Switch {datapath.id} ***")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            # ignore lldp packet
            return

        dst = eth.dst
        src = eth.src
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})

        # L2 Learning
        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # L3 Processing & ML Classification
        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        if ipv4_pkt:
            src_ip = ipv4_pkt.src
            dst_ip = ipv4_pkt.dst
            pkt_len = len(msg.data)
            
            # Update Flow Stats
            flow = self.flow_stats[(src_ip, dst_ip)]
            flow['tot_fwd_pkts'] += 1
            flow['total_bytes'] += pkt_len
            flow['fwd_pkt_len_max'] = max(flow['fwd_pkt_len_max'], pkt_len)
            flow['pkt_lengths'].append(pkt_len)
            
            # Calculate dynamic features for ML
            current_time = time.time()
            duration = max(0.001, current_time - flow['start_time']) * 1000000 # Microseconds
            
            # Extract 8 features mimicking CICIDS2017
            features = [
                duration,                                                # Flow Duration
                flow['tot_fwd_pkts'],                                    # Total Fwd Packets
                flow['tot_bwd_pkts'],                                    # Total Backward Packets (mocked)
                flow['fwd_pkt_len_max'],                                 # Fwd Packet Length Max
                flow['bwd_pkt_len_min'],                                 # Bwd Packet Length Min
                (flow['total_bytes'] / (duration/1000000)),              # Flow Bytes/s
                (flow['tot_fwd_pkts'] / (duration/1000000)),             # Flow Packets/s
                sum(flow['pkt_lengths']) / len(flow['pkt_lengths'])      # Packet Length Mean
            ]
            
            # Only classify if we have collected a small burst to avoid classifying single pings
            # Or every N packets. For demo, we classify every 50 packets to save CPU, 
            # or if packet rate is extremely high.
            if flow['tot_fwd_pkts'] % 50 == 0:
                is_ddos = predict.predict_traffic(features)
                
                # Log event
                details = f"Pkts/s: {features[6]:.2f}, Bytes/s: {features[5]:.2f}"
                db_manager.log_event(src_ip, dst_ip, is_ddos, details)
                
                if is_ddos == 1:
                    self.logger.warning(f"ATTACK DETECTED from {src_ip} -> {dst_ip}")
                    self.block_ip(datapath, src_ip)
                    # We drop the current packet instead of forwarding
                    return

        # Forward normal traffic
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst)
            # Verify if we have a valid buffer_id
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)
                return
            else:
                self.add_flow(datapath, 1, match, actions)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)
