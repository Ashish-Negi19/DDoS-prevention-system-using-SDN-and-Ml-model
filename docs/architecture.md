# Architecture Overview: SDN + ML DDoS Mitigation System

This document outlines the detailed flow of data and control in the system.

## 1. High-Level Architecture Diagram

```text
+-------------------------------------------------------------+
|                     APPLICATION PLANE                       |
|                                                             |
|  +----------------+     +-------------------------------+   |
|  | Flask Dashboard| <-> | SQLite Database (Logs/Events) |   |
|  +----------------+     +-------------------------------+   |
|          ^                              ^                   |
|          | HTTP/REST                    | SQL               |
|          v                              v                   |
|  +------------------------------------------------------+   |
|  |                  ML Prediction Engine                |   |
|  |  (Scikit-learn: RF + SVM + KNN Ensemble Classifier)  |   |
|  +------------------------------------------------------+   |
+-----------------------------^-------------------------------+
                              | (Feature Stats / Prediction)
+-----------------------------v-------------------------------+
|                       CONTROL PLANE                         |
|                                                             |
|  +------------------------------------------------------+   |
|  |                 Ryu SDN Controller                   |   |
|  |  - Feature Extraction (Packet parsing)               |   |
|  |  - Flow Rule Injection (Mitigation)                  |   |
|  |  - Topology Management                               |   |
|  +------------------------------------------------------+   |
+-----------------------------^-------------------------------+
                              | OpenFlow 1.3 (Port 6653)
+-----------------------------v-------------------------------+
|                         DATA PLANE                          |
|                                                             |
|  +--------+         +-----------------+         +--------+  |
|  | Host 1 | <-----> | Open vSwitch 1  | <-----> | Host 2 |  |
|  +--------+         +-----------------+         +--------+  |
|                             ^                               |
|                             |                               |
|                     Attacker Traffic                        |
+-------------------------------------------------------------+
```

## 2. Component Interaction Flow

1. **Traffic Generation (Mininet):** 
   Virtual hosts (e.g., `h1`, `h2`) generate traffic. An attacker host (`h3`) starts sending a flood of packets (DDoS simulation) to a victim (`h1`).
   
2. **Packet Processing (Open vSwitch):**
   The Open vSwitch (OVS) receives the packets. Since it has no rule for this new flood of traffic, it triggers an OpenFlow `PacketIn` event and sends the packet header/payload to the Ryu Controller.

3. **Feature Extraction (Ryu):**
   The Ryu controller's application intercepts the `PacketIn` message. It extracts IP headers, MAC addresses, and calculates flow statistics mimicking CICIDS2017 features (e.g., estimating Flow Duration, Packet Sizes, Flow Bytes/s).

4. **Classification (ML Module):**
   Ryu passes these extracted features to the `predict.py` module.
   The data is scaled using the pre-fitted `StandardScaler` and fed into the trained `VotingClassifier` (Ensemble of RF, SVM, KNN).
   The ML model returns a prediction: `0` (Normal) or `1` (DDoS).

5. **Mitigation (Ryu):**
   If the prediction is `1` (DDoS), the Ryu controller constructs an OpenFlow `FlowMod` message. 
   This message instructs the switch to add a rule: "Match packets from Source IP X, Action: DROP." 
   The switch installs the rule, instantly blocking further traffic from the attacker without bothering the controller.

6. **Logging & Monitoring (Database & Dashboard):**
   The Ryu controller simultaneously logs this event into the SQLite database (`security_events` and `blocked_ips` tables).
   The Flask application serves the dashboard, which periodically fetches data from the SQLite database via REST API to update the UI charts and tables, alerting the network administrator.
