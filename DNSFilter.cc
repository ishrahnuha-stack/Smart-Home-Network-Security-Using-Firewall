#include <omnetpp.h>
#include "HybridDNSDetector.h"
#include <string>
#include <vector>
#include <map>
#include <cstdint>
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/networklayer/common/L3AddressResolver.h"
#include "inet/networklayer/common/L3AddressTag_m.h"
#include "inet/transportlayer/common/L4PortTag_m.h"
#include "inet/transportlayer/contract/udp/UdpSocket.h"
using namespace omnetpp;
using namespace inet;
class DNSFilter : public cSimpleModule,
                  public UdpSocket::ICallback
{
  private:
    HybridDNSDetector detector;
    // Live display: retain the latest actual blocked query.
    std::string lastBlockedDomain = "None";
    std::string lastBlockedDevice = "None";
    std::string lastBlockingReason = "None";
    std::string lastBlockedSeverity = "-";
    std::string lastBlockedTime = "-";
    int currentRiskScore = 0;
    int lastBlockedRiskScore = 0;
    bool blacklistEnabled=true, automaticEnabled=true, domainPolicyEnabled=true;
    int riskThreshold=60;
    long blacklistDetections=0, automaticDetections=0, suspiciousDetections=0, domainPolicyBlocks=0;
    long truePositive=0, trueNegative=0, falsePositive=0, falseNegative=0;
    // Test labels are used only for evaluation and synthetic destination mapping.
    bool isActualThreat(const std::string& domain) const {
        static const std::set<std::string> truth={
            "botnet-c2.example", "fake-bank.example", "malicious-download.example",
            "unauthorized-storage.example", "malware-download.example", "malicious-storage.example",
            "unsafe-server.example", "x7k9p2z8q4m6.example", "a8d92kx7p31z.example", "account-update.example"};
        return truth.count(HybridDNSDetector::normalize(domain)) != 0;
    }
    UdpSocket socket;
    cMessage *timer = nullptr;
    cMessage *timeoutTimer = nullptr;
    simtime_t queryTimeout = 2;
    long timedOutQueries = 0;
    long lateResponses = 0;
    bool isServer = false;
    bool filteringEnabled = true;
    bool socketStarted = false;
    std::string deviceName;
    std::string normalDomain;
    std::string threatDomain;
    simtime_t threatStartTime;
    simtime_t threatStopTime;
    // Statistics
    long totalQueries = 0;
    long allowedQueries = 0;
    long blockedQueries = 0;
    long receivedResponses = 0;
    long botnetEvents = 0;
    long phishingEvents = 0;
    long malwareEvents = 0;
    long policyViolations = 0;
    long blockedThreatQueries = 0;
    long allowedThreatQueries = 0;
    long communicationAttempts = 0;
    unsigned long nextQueryId = 0;
    double totalResponseTime = 0;
    std::map<unsigned long, simtime_t> pendingQueries;
    cOutVector responseTimeVector;
    // Source IP to device name mapping
    std::map<std::string, std::string> deviceAddresses;
    // Threat database
    std::map<std::string, std::string> threatDatabase = {
        {"botnet-c2.example", "Botnet C&C"},
        {"fake-bank.example", "Phishing"},
        {"malicious-download.example", "Malware"},
        {"unauthorized-storage.example",
         "Policy violation"}
    };
    // Device-specific DNS access policies
    std::map<std::string, std::string> devicePolicy = {
        {"camera", "camera-cloud.example"},
        {"sensor", "sensor-cloud.example"},
        {"smartphone", "smart-home.example"},
        {"laptop", "firmware-update.example"},
        {"alarm", "alarm-cloud.example"}
    };
    // Device-specific cloud service ports
    std::map<std::string, int> servicePorts = {
        {"camera", 5001},
        {"sensor", 5002},
        {"smartphone", 5003},
        {"alarm", 5004},
        {"laptop", 5005}
    };
    // =====================================
    // CREATE UDP PACKET
    // =====================================
    Packet *createPacket(
        const char *name,
        const std::string& text)
    {
        std::vector<uint8_t> bytes(
            text.begin(), text.end());
        auto payload =
            makeShared<BytesChunk>(bytes);
        auto packet = new Packet(name);
        packet->insertAtBack(payload);
        return packet;
    }
    // =====================================
    // READ UDP PAYLOAD
    // =====================================
    std::string readPacket(Packet *packet)
    {
        auto payload =
            packet->peekDataAsBytes();
        const auto& bytes =
            payload->getBytes();
        return std::string(
            bytes.begin(), bytes.end());
    }
    // =====================================
    // IDENTIFY REGISTERED DEVICES
    // =====================================
    void loadDeviceAddresses()
    {
        cModule *network =
            getParentModule()->getParentModule();
        for (const auto& entry : devicePolicy)
        {
            cModule *host =
                network->getSubmodule(
                    entry.first.c_str());
            if (!host)
                throw cRuntimeError(
                    "Device not found: %s",
                    entry.first.c_str());
            L3Address address =
                L3AddressResolver()
                    .addressOf(host);
            deviceAddresses[address.str()] =
                entry.first;
            EV_INFO << "DNS DEVICE REGISTERED: "
                    << entry.first
                    << " | IP: "
                    << address
                    << "\n";
        }
    }
    std::string identifyDevice(
        const L3Address& address)
    {
        auto entry =
            deviceAddresses.find(address.str());
        if (entry == deviceAddresses.end())
            return "unknown";
        return entry->second;
    }
    // =====================================
    // CLASSIFY DNS REQUEST
    // =====================================
    std::string detectDomain(const std::string& client, const std::string& domain)
    {
        currentRiskScore = 0;
        if (!filteringEnabled) return "Filtering disabled";
        auto r=detector.analyze(domain, blacklistEnabled, automaticEnabled, riskThreshold);
        currentRiskScore = r.score;
        EV_INFO << "DOMAIN ANALYSIS | " << domain << " | length=" << r.length
                << " | digit ratio=" << r.digitRatio << " | entropy=" << r.entropy
                << " | score=" << r.score << "\n";
        if (r.blacklisted) { ++blacklistDetections; return "Blacklist Match"; }
        if (r.blocked) { ++automaticDetections; return "Automatic Detection"; }
        if (r.score>=30) { ++suspiciousDetections; EV_WARN << "Suspicious domain: " << domain << "\n"; }
        if (domainPolicyEnabled) {
            auto it=devicePolicy.find(client);
            if(it==devicePolicy.end()) { ++domainPolicyBlocks; return "Unknown device"; }
            if(it->second!=HybridDNSDetector::normalize(domain)) { ++domainPolicyBlocks; return "Policy violation"; }
        }
        return "Allowed";
    }
    // =====================================
    // COUNT THREAT EVENTS
    // =====================================
    void countThreat(
        const std::string& category)
    {
        if (category == "Botnet C&C")
            botnetEvents++;
        else if (category == "Phishing")
            phishingEvents++;
        else if (category == "Malware")
            malwareEvents++;
        else if (category == "Policy violation" ||
                 category == "Unknown device")
            policyViolations++;
    }
    // =====================================
    // SECURITY EVENT LOGGER
    // =====================================
    void logSecurityEvent(
        const std::string& client,
        const std::string& domain,
        const std::string& category,
        bool blocked)
    {
        std::string severity = "LOW";
        if (category == "Botnet C&C" ||
            category == "Phishing" ||
            category == "Malware" || category == "Blacklist Match" ||
            category == "Automatic Detection")
        {
            severity = "HIGH";
        }
        else if (category == "Policy violation" ||
                 category == "Unknown device")
        {
            severity = "MEDIUM";
        }
        if (blocked)
        {
            lastBlockedDomain = domain;
            lastBlockedDevice = client;
            lastBlockingReason = category;
            lastBlockedSeverity = severity;
            lastBlockedRiskScore = currentRiskScore;
            lastBlockedTime = simTime().str();
            EV_WARN
                << "\n===== SECURITY EVENT =====\n"
                << "Time: " << simTime() << "\n"
                << "Device: " << client << "\n"
                << "Domain: " << domain << "\n"
                << "Threat: " << category << "\n"
                << "Severity: " << severity << "\n"
                << "Decision: BLOCKED\n"
                << "==========================\n";
        }
        else
        {
            EV_INFO
                << "DNS ALLOWED"
                << " | Time: " << simTime()
                << " | Device: " << client
                << " | Domain: " << domain
                << " | Category: " << category
                << "\n";
        }
    }
  protected:
    // =====================================
    // INITIALIZATION
    // =====================================
    void initialize() override
    {
        isServer =
            par("isServer").boolValue();
        filteringEnabled =
            par("filteringEnabled").boolValue();
        blacklistEnabled=par("blacklistEnabled").boolValue();
        automaticEnabled=par("automaticEnabled").boolValue();
        domainPolicyEnabled=par("domainPolicyEnabled").boolValue();
        riskThreshold=par("riskThreshold").intValue();
        if(riskThreshold<1 || riskThreshold>100) throw cRuntimeError("Invalid riskThreshold");
        if(isServer && filteringEnabled && blacklistEnabled)
            detector.loadBlacklist(par("blacklistFile").stringValue());
        WATCH(blacklistDetections); WATCH(automaticDetections); WATCH(suspiciousDetections); WATCH(domainPolicyBlocks);
        WATCH(truePositive); WATCH(trueNegative); WATCH(falsePositive); WATCH(falseNegative);
        deviceName =
            par("deviceName").stringValue();
        normalDomain =
            par("normalDomain").stringValue();
        threatDomain =
            par("threatDomain").stringValue();
        threatStartTime =
            par("threatStartTime").doubleValue();
        threatStopTime =
            par("threatStopTime").doubleValue();
        responseTimeVector.setName(
            "DNSResponseTime");
        WATCH(totalQueries);
        WATCH(allowedQueries);
        WATCH(blockedQueries);
        WATCH(receivedResponses);
        WATCH(botnetEvents);
        WATCH(phishingEvents);
        WATCH(malwareEvents);
        WATCH(policyViolations);
        WATCH(blockedThreatQueries);
        WATCH(allowedThreatQueries);
        WATCH(communicationAttempts);
        WATCH(totalResponseTime);
        queryTimeout = par("queryTimeout").doubleValue();
        if (queryTimeout <= SIMTIME_ZERO)
            throw cRuntimeError("queryTimeout must be positive");
        WATCH(timedOutQueries);
        WATCH(lateResponses);
        timer = new cMessage("DNS Timer");
        if (!isServer) timeoutTimer = new cMessage("DNS Timeout");
        if (isServer)
        {
            scheduleAt(0.5, timer);
        }
        else
        {
            scheduleAt(
                par("startTime").doubleValue(),
                timer);
        }
    }
    // =====================================
    // START UDP SOCKET
    // =====================================
    void startSocket()
    {
        socket.setOutputGate(
            gate("socketOut"));
        socket.setCallback(this);
        int port = isServer
            ? 53
            : par("localPort").intValue();
        socket.bind(port);
        socketStarted = true;
        if (isServer)
        {
            loadDeviceAddresses();
            EV_INFO
                << "\n===== DNS SERVER STARTED =====\n"
                << "Listening port: " << port << "\n"
                << "Filtering: "
                << (filteringEnabled ? "ON" : "OFF")
                << "\n"
                << "==============================\n";
        }
        else
        {
            EV_INFO
                << "DNS CLIENT STARTED: "
                << deviceName
                << " | Local port: "
                << port << "\n";
        }
    }
    // =====================================
    // HANDLE SIMULATION EVENTS
    // =====================================
    void scheduleTimeout()
    {
        if (!timeoutTimer) return;
        if (timeoutTimer->isScheduled()) cancelEvent(timeoutTimer);
        if (pendingQueries.empty()) return;
        simtime_t earliest = pendingQueries.begin()->second + queryTimeout;
        scheduleAt(earliest < simTime() ? simTime() : earliest, timeoutTimer);
    }

    void expireQueries(bool reschedule = true)
    {
        while (!pendingQueries.empty()) {
            auto it = pendingQueries.begin();
            if (simTime() - it->second < queryTimeout) break;
            ++timedOutQueries;
            EV_WARN << "DNS QUERY TIMEOUT | Device: " << deviceName
                    << " | Query ID: " << it->first
                    << " | Time: " << simTime() << "\n";
            pendingQueries.erase(it);
        }
        if (reschedule) scheduleTimeout();
    }

    void handleMessage(cMessage *msg) override
    {
        if (msg == timeoutTimer) { expireQueries(); return; }
        if (msg == timer)
        {
            if (!socketStarted)
                startSocket();
            if (isServer)
                return;
            sendDNSQuery();
            scheduleAt(
                simTime() +
                par("sendInterval").doubleValue(),
                timer);
        }
        else
        {
            socket.processMessage(msg);
        }
    }
    // =====================================
    // GENERATE DNS REQUEST
    // =====================================
    void sendDNSQuery()
    {
        std::string domain = normalDomain;
        bool threatActive =
            !threatDomain.empty() &&
            simTime() >= threatStartTime &&
            simTime() < threatStopTime;
        if (threatActive)
        {
            domain = threatDomain;
            EV_WARN
                << "SIMULATED THREAT REQUEST"
                << " | Device: "
                << deviceName
                << " | Domain: "
                << domain
                << " | Time: "
                << simTime()
                << "\n";
        }
        // Extra test traffic windows, independent of detection configuration.
        std::string unknown=par("unknownThreatDomain").stringValue();
        std::string benign=par("benignTestDomain").stringValue();
        if (!unknown.empty() && simTime()>=30 && simTime()<40) domain=unknown;
        if (!benign.empty() && simTime()>=40 && simTime()<50) domain=benign;
        unsigned long id = nextQueryId++;
        pendingQueries[id] = simTime();
        scheduleTimeout();
        totalQueries++;
        std::string query =
            std::to_string(id)
            + "|" + domain;
        std::string packetName =
            "DNS-Query-" + deviceName;
        auto packet =
            createPacket(
                packetName.c_str(), query);
        L3Address destination =
            L3AddressResolver().resolve(
                par("serverAddress")
                    .stringValue());
        socket.sendTo(
            packet,
            destination,
            par("destPort").intValue());
        EV_INFO
            << "DNS QUERY SENT"
            << " | Device: " << deviceName
            << " | Domain: " << domain
            << " | Query ID: " << id
            << "\n";
    }
    // =====================================
    // PROCESS DNS QUERY AT SERVER
    // =====================================
    void processDNSQuery(Packet *packet)
    {
        std::string text = readPacket(packet);
        size_t separator = text.find('|');
        if (separator == std::string::npos)
        {
            EV_WARN << "Invalid DNS query\n";
            return;
        }
        std::string queryId =
            text.substr(0, separator);
        std::string domain =
            text.substr(separator + 1);
        L3Address clientAddress =
            packet->getTag<L3AddressInd>()
                  ->getSrcAddress();
        int clientPort =
            packet->getTag<L4PortInd>()
                  ->getSrcPort();
        std::string client =
            identifyDevice(clientAddress);
        totalQueries++;
        bool actualThreat=isActualThreat(domain);
        std::string category=detectDomain(client,domain);
        bool blocked=filteringEnabled && category!="Allowed";
        // Count known threat types only when actually detected by blacklist.
        if(category=="Blacklist Match") {
            auto it=threatDatabase.find(HybridDNSDetector::normalize(domain));
            if(it!=threatDatabase.end()) countThreat(it->second);
        } else if(category=="Policy violation" || category=="Unknown device") countThreat(category);
        if(actualThreat && blocked) ++truePositive;
        else if(actualThreat) ++falseNegative;
        else if(blocked) ++falsePositive;
        else ++trueNegative;
        std::string response;
        if (blocked)
        {
            blockedQueries++;
            if(actualThreat) blockedThreatQueries++;
            response =
                queryId + "|BLOCKED|"
                + domain + "|" + category;
        }
        else
        {
            allowedQueries++;
            if (actualThreat)
                allowedThreatQueries++;
            // Legitimate domains resolve to cloudServer.
            // Simulated threat domains resolve to
            // threatServer.
            const char *destinationHost =
                actualThreat
                    ? "threatServer"
                    : "cloudServer";
            L3Address resolvedAddress =
                L3AddressResolver()
                    .resolve(destinationHost);
            response =
                queryId + "|ALLOWED|"
                + domain + "|"
                + resolvedAddress.str();
            EV_INFO
                << "DNS RESOLVED IP: "
                << resolvedAddress
                << "\n";
        }
        logSecurityEvent(
            client,
            domain,
            category,
            blocked);
        auto reply =
            createPacket(
                "DNS-Response", response);
        socket.sendTo(
            reply,
            clientAddress,
            clientPort);
    }
    // =====================================
    // SEND SIMULATED SERVICE PACKET
    // AFTER SUCCESSFUL DNS RESOLUTION
    // =====================================
    void sendServiceRequest(
        const std::string& domain,
        const std::string& ip)
    {
        auto policy =
            servicePorts.find(deviceName);
        if (policy == servicePorts.end())
        {
            EV_WARN
                << "Unknown client service policy\n";
            return;
        }
        bool suspicious =
            isActualThreat(domain);
        int destinationPort =
            suspicious ? 9000 : policy->second;
        std::string packetName =
            suspicious
                ? "Simulated-Threat-Request"
                : "DNS-Resolved-Service-Request";
        // Harmless synthetic payload.
        // No actual malware is executed.
        auto request =
            createPacket(
                packetName.c_str(),
                "SIMULATED_REQUEST");
        L3Address destination =
            L3AddressResolver()
                .resolve(ip.c_str());
        socket.sendTo(
            request,
            destination,
            destinationPort);
        communicationAttempts++;
        if (suspicious)
        {
            EV_WARN
                << "SIMULATED THREAT CONNECTION ATTEMPT"
                << " | Device: " << deviceName
                << " | Domain: " << domain
                << " | Destination: " << ip
                << " | Port: " << destinationPort
                << "\n";
        }
        else
        {
            EV_INFO
                << "LEGITIMATE SERVICE REQUEST"
                << " | Device: " << deviceName
                << " | Destination: " << ip
                << " | Port: " << destinationPort
                << "\n";
        }
    }
    // =====================================
    // PROCESS DNS RESPONSE AT CLIENT
    // =====================================
    void processDNSResponse(Packet *packet)
    {
        std::string text = readPacket(packet);
        size_t p1 = text.find('|');
        if (p1 == std::string::npos)
            return;
        size_t p2 = text.find('|', p1 + 1);
        if (p2 == std::string::npos)
            return;
        size_t p3 = text.find('|', p2 + 1);
        if (p3 == std::string::npos)
            return;
        unsigned long queryId;
        try
        {
            queryId =
                std::stoul(text.substr(0, p1));
        }
        catch (...)
        {
            EV_WARN << "Invalid DNS response ID\n";
            return;
        }
        std::string decision =
            text.substr(
                p1 + 1,
                p2 - p1 - 1);
        std::string domain =
            text.substr(
                p2 + 1,
                p3 - p2 - 1);
        std::string result =
            text.substr(p3 + 1);
        auto pending =
            pendingQueries.find(queryId);
        if (pending == pendingQueries.end()) {
            ++lateResponses;
            return;
        }
        if (simTime() - pending->second >= queryTimeout) {
            expireQueries();
            ++lateResponses;
            return;
        }
        // Calculate DNS round-trip response time
        double responseTime =
            (simTime() - pending->second).dbl();
        totalResponseTime += responseTime;
        responseTimeVector.record(responseTime);
        pendingQueries.erase(pending);
        scheduleTimeout();
        receivedResponses++;
        EV_INFO
            << "DNS RESPONSE TIME: "
            << responseTime
            << " seconds\n";
        if (decision == "BLOCKED")
        {
            blockedQueries++;
            if (isActualThreat(domain))
            {
                blockedThreatQueries++;
            }
            EV_WARN
                << "DOMAIN ACCESS REJECTED"
                << " | Device: " << deviceName
                << " | Domain: " << domain
                << " | Reason: " << result
                << "\n";
            // Do not generate any service packet
            // after blocked DNS resolution.
            return;
        }
        if (decision == "ALLOWED")
        {
            allowedQueries++;
            if (isActualThreat(domain))
            {
                allowedThreatQueries++;
            }
            EV_INFO
                << "DNS RESOLUTION SUCCESSFUL"
                << " | Device: " << deviceName
                << " | Domain: " << domain
                << " | IP: " << result
                << "\n";
            sendServiceRequest(domain, result);
        }
    }
    // =====================================
    // UDP CALLBACK
    // =====================================
    void socketDataArrived(
        UdpSocket *sock,
        Packet *packet) override
    {
        if (isServer)
        {
            processDNSQuery(packet);
        }
        else
        {
            processDNSResponse(packet);
        }
        delete packet;
    }
    void socketErrorArrived(
        UdpSocket *sock,
        Indication *indication) override
    {
        EV_WARN
            << "DNS UDP SOCKET ERROR\n";
        delete indication;
    }
    void socketClosed(
        UdpSocket *sock) override
    {
        // No additional action required
    }
    // =====================================
    // LIVE SIMULATION DISPLAY
    // =====================================
    // Presentation only: separate canvas panels from network nodes.
    void refreshDisplay() const override
    {
        if (!isServer)
        {
            std::string status = "DNS Client: " + deviceName
                + "\nQueries: " + std::to_string(totalQueries)
                + "\nAllowed: " + std::to_string(allowedQueries)
                + "\nBlocked: " + std::to_string(blockedQueries)
                + "\nTimeouts: " + std::to_string(timedOutQueries);
            getDisplayString().setTagArg("t", 0, status.c_str());
            return;
        }

        auto *cloud = getParentModule();
        auto *network = cloud->getParentModule();
        auto *canvas = network->getCanvas();
        auto text = [&](const char *name, double x, double y,
                        int size, const char *color, bool bold) {
            auto *f = dynamic_cast<cTextFigure *>(canvas->getFigure(name));
            if (!f) {
                f = new cTextFigure(name);
                f->setPosition(cFigure::Point(x, y));
                f->setAnchor(cFigure::ANCHOR_NW);
                f->setFont(cFigure::Font("Arial", size,
                    bold ? cFigure::FONT_BOLD : 0));
                f->setColor(cFigure::Color(color));
                canvas->addFigure(f);
            }
            return f;
        };
        auto panel = [&](const char *name, double x, double y,
                         double w, double h, const char *fill) {
            auto *f = new cRectangleFigure(name);
            f->setBounds(cFigure::Rectangle(x, y, w, h));
            f->setCornerRadius(9);
            f->setFilled(true);
            f->setFillColor(cFigure::Color(fill));
            f->setLineColor(cFigure::Color("#CBD5E1"));
            canvas->addFigure(f, 0);
        };

        if (!canvas->getFigure("securityDnsPanel")) {
            // Presentation coordinates only; network connections are unchanged.
            auto place = [&](const char *name, const char *x, const char *y) {
                if (auto *m = network->getSubmodule(name)) {
                    m->getDisplayString().setTagArg("p", 0, x);
                    m->getDisplayString().setTagArg("p", 1, y);
                }
            };
            auto& bg = network->getDisplayString();
            bg.setTagArg("bgb", 0, "1370");
            bg.setTagArg("bgb", 1, "710");
            bg.setTagArg("bgb", 2, "#F1F5F9");
            place("configurator", "435", "100");
            place("cloudServer", "635", "140");
            place("threatServer", "865", "140");
            place("gateway", "715", "300");
            place("homeSwitch", "715", "440");
            place("firewall", "1165", "535");
            place("camera", "145", "640");
            place("sensor", "410", "640");
            place("smartphone", "675", "640");
            place("alarm", "940", "640");
            place("laptop", "1205", "640");
            if (auto *fw = network->getSubmodule("firewall")) {
                fw->getDisplayString().setTagArg("t", 1, "t");
                fw->getDisplayString().setTagArg("t", 2, "#1E3A5F");
            }
            panel("securityDnsPanel", 20, 25, 350, 275, "#FFFFFF");
            panel("securityAlertPanel", 20, 315, 350, 245, "#FFF5F5");
            text("securityDnsTitle", 38, 42, 18, "#1E3A5F", true)
                ->setText("HYBRID DNS SECURITY");
            text("securityAlertTitle", 38, 332, 18, "#B91C1C", true)
                ->setText("LATEST DNS ALERT");
            panel("securityFirewallPanel", 990, 25, 350, 535, "#FFFFFF");
            text("securityFirewallTitle", 1008, 42, 18, "#1E3A5F", true)
                ->setText("GATEWAY FIREWALL");
        }

        // Compact service labels avoid collisions at the device row.
        auto serviceLabel = [&](const char *name, const char *label) {
            if (auto *m = network->getSubmodule(name)) {
                m->getDisplayString().setTagArg("t", 0, label);
                m->getDisplayString().setTagArg("t", 1, "t");
                m->getDisplayString().setTagArg("t", 2, "#334155");
            }
        };
        serviceLabel("camera", "Services: 5001");
        serviceLabel("sensor", "Services: 5002 / 5004");
        serviceLabel("smartphone", "Services: 5003 / 5005");
        serviceLabel("alarm", "Services: 5004");
        serviceLabel("laptop", "Services: 5003 / 5005");

        // Use individual rows for predictable line spacing and alignment.
        auto row = [&](const char *name, double y, const char *label,
                       const std::string& value, const char *color) {
            std::string key = std::string(name) + "Label";
            text(key.c_str(), 38, y, 17, "#334155", false)->setText(label);
            auto *v = text(name, 350, y, 17, color, true);
            v->setAnchor(cFigure::ANCHOR_NE);
            v->setText(value.c_str());
        };
        row("dnsState", 78, "Filter", filteringEnabled ? "ON" : "OFF", "#1E3A5F");
        row("dnsTotal", 103, "Total queries", std::to_string(totalQueries), "#1E3A5F");
        row("dnsAllowed", 128, "Allowed queries", std::to_string(allowedQueries), "#15803D");
        row("dnsBlocked", 153, "Blocked queries", std::to_string(blockedQueries), "#B91C1C");
        row("dnsBlacklist", 178, "Blacklist blocks", std::to_string(blacklistDetections), "#334155");
        row("dnsAutomatic", 203, "Automatic blocks", std::to_string(automaticDetections), "#334155");
        row("dnsPolicy", 228, "Policy blocks", std::to_string(domainPolicyBlocks), "#334155");
        row("dnsWarnings", 253, "Suspicious warnings", std::to_string(suspiciousDetections), "#B45309");

        auto alertRow = [&](const char *name, double y, const std::string& value) {
            text(name, 38, y, 16, "#991B1B", false)->setText(value.c_str());
        };
        bool hasAlert = blockedQueries > 0;
        alertRow("alertDevice", 368, hasAlert ? "Device: " + lastBlockedDevice : "No blocked domains yet");
        alertRow("alertDomain", 393, hasAlert ? lastBlockedDomain : "");
        alertRow("alertScore", 418, hasAlert ? "Risk score: " + std::to_string(lastBlockedRiskScore) : "");
        alertRow("alertReason", 443, hasAlert ? "Reason: " + lastBlockingReason : "");
        alertRow("alertSeverity", 468, hasAlert ? "Severity: " + lastBlockedSeverity : "");
        alertRow("alertTime", 493, hasAlert ? "Time: " + lastBlockedTime + " s" : "");
        std::string status = std::string("Filter: ")
            + (filteringEnabled ? "ON" : "OFF")
            + "\nTotal queries: " + std::to_string(totalQueries)
            + "\nAllowed queries: " + std::to_string(allowedQueries)
            + "\nBlocked queries: " + std::to_string(blockedQueries)
            + "\nBlacklist blocks: " + std::to_string(blacklistDetections)
            + "\nAutomatic blocks: " + std::to_string(automaticDetections)
            + "\nPolicy blocks: " + std::to_string(domainPolicyBlocks)
            + "\nSuspicious warnings: " + std::to_string(suspiciousDetections);
        cloud->getDisplayString().setTagArg("t", 0, "Cloud / DNS Server");
        cloud->getDisplayString().setTagArg("t", 1, "t");
        cloud->getDisplayString().setTagArg("t", 2, "#1E3A5F");
        getDisplayString().setTagArg("t", 0, status.c_str());
    }
    // =====================================
    // FINAL SIMULATION STATISTICS
    // =====================================
    void finish() override
    {
        if (!isServer) {
            expireQueries(false);
            recordScalar("dnsTimeouts", timedOutQueries);
            recordScalar("dnsPendingAtEnd", pendingQueries.size());
            recordScalar("dnsLateOrUnknownResponses", lateResponses);
            EV_INFO << "DNS TIMEOUT SUMMARY | Device: " << deviceName
                    << " | Timeouts: " << timedOutQueries
                    << " | Pending at end: " << pendingQueries.size()
                    << " | Late/unknown replies: " << lateResponses << "\n";
        }
        if(isServer) {
            recordScalar("blacklistDetections",blacklistDetections);
            recordScalar("automaticDetections",automaticDetections);
            recordScalar("suspiciousDetections",suspiciousDetections);
            recordScalar("domainPolicyBlocks",domainPolicyBlocks);
            recordScalar("truePositive",truePositive); recordScalar("trueNegative",trueNegative);
            recordScalar("falsePositive",falsePositive); recordScalar("falseNegative",falseNegative);
            long n=truePositive+trueNegative+falsePositive+falseNegative;
            if(n) recordScalar("detectionAccuracy",100.0*(truePositive+trueNegative)/n);
            if(truePositive+falseNegative) recordScalar("detectionRate",100.0*truePositive/(truePositive+falseNegative));
            if(falsePositive+trueNegative) recordScalar("falsePositiveRate",100.0*falsePositive/(falsePositive+trueNegative));
            if(truePositive+falsePositive) recordScalar("precision",100.0*truePositive/(truePositive+falsePositive));
        }
        double averageResponseTime =
            receivedResponses > 0
                ? totalResponseTime /
                  receivedResponses
                : 0;
        long threatQueries =
            blockedThreatQueries +
            allowedThreatQueries;
        double threatBlockingRate =
            threatQueries > 0
                ? 100.0 * blockedThreatQueries /
                  threatQueries
                : 0;
        recordScalar(
            "totalDNSQueries", totalQueries);
        recordScalar(
            "allowedDNSQueries", allowedQueries);
        recordScalar(
            "blockedDNSQueries", blockedQueries);
        recordScalar(
            "receivedDNSResponses",
            receivedResponses);
        recordScalar(
            "botnetEvents", botnetEvents);
        recordScalar(
            "phishingEvents", phishingEvents);
        recordScalar(
            "malwareEvents", malwareEvents);
        recordScalar(
            "policyViolations", policyViolations);
        recordScalar(
            "blockedThreatQueries",
            blockedThreatQueries);
        recordScalar(
            "allowedThreatQueries",
            allowedThreatQueries);
        recordScalar(
            "communicationAttempts",
            communicationAttempts);
        if (threatQueries > 0)
        {
            recordScalar(
                "threatBlockingRate",
                threatBlockingRate);
        }
        if (!isServer && receivedResponses > 0)
        {
            recordScalar(
                "averageDNSResponseTime",
                averageResponseTime);
        }
        EV_INFO
            << "\n===== DNS SECURITY SUMMARY =====\n"
            << "Module: " << getFullPath() << "\n"
            << "Total DNS queries: "
            << totalQueries << "\n"
            << "Allowed queries: "
            << allowedQueries << "\n"
            << "Blocked queries: "
            << blockedQueries << "\n"
            << "Botnet events: "
            << botnetEvents << "\n"
            << "Phishing events: "
            << phishingEvents << "\n"
            << "Malware events: "
            << malwareEvents << "\n"
            << "Policy violations: "
            << policyViolations << "\n"
            << "Communication attempts: "
            << communicationAttempts << "\n"
            << "Threat blocking rate: "
            << threatBlockingRate << "%\n"
            << "================================\n";
    }
  public:
    ~DNSFilter() override
    {
        cancelAndDelete(timer);
        cancelAndDelete(timeoutTimer);
    }
};
Define_Module(DNSFilter);
