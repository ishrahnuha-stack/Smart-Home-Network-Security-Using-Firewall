# Smart-Home-Network-Security-Using-Firewall

## Project Overview

This project presents a multi-layer smart home security system developed using OMNeT++ and the INET framework. The system monitors network traffic, prevents unauthorized access, detects suspicious domains and automatically responds to abnormal device behavior.

## Implemented Features

- Smart Home Network Simulation
- Gateway Firewall and Device Access Control
- Hybrid DNS Filtering
- Blacklist-Based Detection
- Heuristic-Based Domain Detection
- Device-Specific Domain Policy
- Real-Time Traffic Monitoring
- Rule-Based Intrusion Detection System
- Automatic Threat Response
- Packet Rate Limiting
- DNS Throttling
- Temporary Device Quarantine
- Automatic Access Recovery
- DNS Timeout Handling
- Central Security Dashboard

## Technologies Used

- OMNeT++ 6.5.0
- INET 4.7.0
- C++
- NED
- IPv4 and UDP

## How to Run

1. Install OMNeT++ 6.5.0.
2. Install and build INET 4.7.0.
3. Clone or download this repository.
4. Import the project into the OMNeT++ IDE.
5. Configure the INET project reference and build the project.
6. Open omnetpp.ini.
7. Select Run As > OMNeT++ Simulation.
8. Select FullSecurityDemo to demonstrate the integrated security system.

## Application Preview

### 1. Network Architecture

![Network Architecture](topology.png)

### 2. Simulation Configuration

The simulation is configured and executed using OMNeT++ and Qtenv.

![Simulation Configuration](image1.png)

### 3. Live Simulation Dashboard

The dashboard provides real-time monitoring of DNS queries, allowed and blocked requests, blacklist detection, automatic blocking, suspicious activities, and security alerts.

![Simulation Dashboard](output.png)


---
## Project Status

Core implementation has been completed. Individual module validation, comparative experiments and final performance evaluation are currently in progress.

## Academic Information

Computer Network Course Project

Department of Computer Science and Engineering

International Islamic University Chittagong (IIUC)
