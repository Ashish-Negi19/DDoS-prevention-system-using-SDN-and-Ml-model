#!/usr/bin/python

from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info
from mininet.link import TCLink
import time

def create_topology():
    net = Mininet(controller=RemoteController, switch=OVSKernelSwitch, link=TCLink)

    info('*** Adding Controller ***\n')
    # Connects to the Ryu controller running locally on port 6653
    c0 = net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)

    info('*** Adding Switch ***\n')
    s1 = net.addSwitch('s1', protocols='OpenFlow13')

    info('*** Adding Hosts ***\n')
    h1 = net.addHost('h1', ip='10.0.0.1', mac='00:00:00:00:00:01') # Victim
    h2 = net.addHost('h2', ip='10.0.0.2', mac='00:00:00:00:00:02') # Normal User
    h3 = net.addHost('h3', ip='10.0.0.3', mac='00:00:00:00:00:03') # Attacker
    h4 = net.addHost('h4', ip='10.0.0.4', mac='00:00:00:00:00:04') # Normal User

    info('*** Creating Links ***\n')
    # Adding links with 100Mbps bandwidth
    net.addLink(h1, s1, bw=100)
    net.addLink(h2, s1, bw=100)
    net.addLink(h3, s1, bw=100)
    net.addLink(h4, s1, bw=100)

    info('*** Starting Network ***\n')
    net.build()
    c0.start()
    s1.start([c0])

    info('*** Network Started. Run CLI to simulate traffic ***\n')
    info('Try: \n')
    info('  Normal Traffic: h2 ping -c 5 h1\n')
    info('  DDoS Traffic:   h3 hping3 --flood -S -p 80 10.0.0.1\n')
    
    CLI(net)

    info('*** Stopping Network ***\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    create_topology()
