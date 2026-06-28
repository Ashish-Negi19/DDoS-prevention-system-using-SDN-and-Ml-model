# Project Report: Intelligent DDoS Detection and Mitigation System using SDN and Machine Learning

## 1. Introduction
The advent of Software-Defined Networking (SDN) has revolutionized network management by decoupling the control plane from the data plane. While this centralized control brings flexibility, it also creates a single point of failure—the SDN controller—which is highly vulnerable to Distributed Denial of Service (DDoS) attacks. This project presents an intelligent, automated system that leverages an ensemble Machine Learning model (Random Forest, SVM, and KNN) to detect DDoS attacks in real-time, and utilizes the Ryu SDN controller with OpenFlow to dynamically mitigate these attacks by blocking malicious traffic.

## 2. Literature Review
Traditional network security relies on perimeter defenses like firewalls and IDS, which often struggle against high-volume, distributed attacks. Recent studies have shifted towards ML-based intrusion detection. Datasets like **CICIDS2017** provide realistic attack scenarios, improving model robustness. By integrating ML directly with the SDN controller, networks can achieve near-instantaneous mitigation, effectively dropping malicious packets at the switch level before they overwhelm the controller.

## 3. Technology Stack
*   **SDN Controller:** Ryu (Python-based, lightweight, highly customizable)
*   **Network Emulator:** Mininet (Creates virtual hosts, switches, controllers, and links)
*   **Protocol:** OpenFlow 1.3 (Standard protocol for SDN communication)
*   **Machine Learning:** scikit-learn (Ensemble of Random Forest, Support Vector Machine, and K-Nearest Neighbors)
*   **Dataset:** CICIDS2017 (Using 8 core network flow features)
*   **Backend & API:** Flask (Python web framework)
*   **Database:** SQLite (Lightweight relational DB for logging events)
*   **Frontend:** HTML5, CSS3, JavaScript (Dashboard for monitoring)

## 4. Methodology
### 4.1 System Architecture
The system consists of three main planes:
1.  **Data Plane (Mininet):** Consists of Open vSwitch (OVS) nodes and virtual hosts. Traffic flows between hosts.
2.  **Control Plane (Ryu Controller):** The central brain. It receives `PacketIn` messages when switches encounter unknown flows.
3.  **Application Plane (ML Module & Dashboard):** The ML module analyzes flow statistics extracted by the Ryu controller. If an attack is detected, it instructs the controller to inject flow rules to block the source IP. The Dashboard continuously polls the database to visualize the network state.

### 4.2 Machine Learning Pipeline
*   **Dataset:** We use features derived from the CICIDS2017 dataset. To handle the scale, we extract 8 key features: `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Fwd Packet Length Max`, `Bwd Packet Length Min`, `Flow Bytes/s`, `Flow Packets/s`, and `Packet Length Mean`.
*   **Models:** 
    *   **Random Forest (RF):** Excellent for non-linear data and feature importance.
    *   **Support Vector Machine (SVM):** Highly effective in high-dimensional spaces.
    *   **K-Nearest Neighbors (KNN):** Good for localized anomaly detection.
*   **Ensemble:** A soft-voting ensemble mechanism combines the predictions of RF, SVM, and KNN to increase accuracy and reduce false positives.

### 4.3 Mitigation Strategy
When the ML model classifies a flow as a DDoS attack, the Ryu controller immediately pushes a high-priority OpenFlow rule (FlowMod) to the originating switch. This rule matches the malicious source IP and sets the action to `DROP`, effectively halting the attack at the ingress point.

## 5. Implementation Steps
1.  **Dataset Preparation:** Generated/sampled CICIDS2017 data, scaled features using `StandardScaler`.
2.  **Model Training:** Trained the ensemble model and saved it via `joblib`.
3.  **SDN Controller:** Developed a Ryu app to handle OpenFlow 1.3, extract packet stats, and query the ML model.
4.  **Backend Integration:** Created an SQLite database to log `security_events` and a Flask app to serve this data via REST API.
5.  **Dashboard UI:** Built a responsive, dynamic web dashboard to display real-time attack data.

## 6. Results and Conclusion
The ensemble model demonstrates high accuracy in distinguishing benign traffic from DDoS attacks. The integration with SDN allows for reaction times in milliseconds, significantly reducing the impact of high-volume attacks on the network infrastructure. This project successfully demonstrates a scalable, intelligent approach to modern network security.

## 7. Viva Voce Questions & Answers
**Q1: Why use SDN for DDoS mitigation instead of a traditional hardware firewall?**
*A1: SDN provides centralized visibility and dynamic programmability. We can push rules instantly to any switch in the network, stopping attacks at the edge, whereas traditional firewalls are static and often placed at the perimeter.*

**Q2: Why use an Ensemble of RF, SVM, and KNN?**
*A2: No single model is perfect. RF handles variance well, SVM finds complex boundaries, and KNN captures localized anomalies. Combining them via voting reduces false positives, which is critical in networking to avoid dropping legitimate traffic.*

**Q3: What features from CICIDS2017 are most critical for detecting DDoS?**
*A3: Features related to packet rates and flow durations (e.g., `Flow Packets/s`, `Total Fwd Packets`, `Flow Duration`). DDoS attacks typically generate a massive amount of small packets in a very short duration.*

**Q4: How does Ryu communicate with Mininet switches?**
*A4: Using the OpenFlow protocol over a secure TCP channel (usually port 6633 or 6653).*

**Q5: What is a PacketIn event?**
*A5: When a switch receives a packet that doesn't match any of its existing flow table rules, it forwards the packet to the controller using a `PacketIn` message to ask what to do with it.*
