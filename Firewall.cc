#include <omnetpp.h>
#include <map>
#include <set>
#include <string>
#include <initializer_list>
#include "TrafficMonitor.h"
#include "ThreatResponse.h"
#include "inet/common/InitStages.h"
#include "inet/common/packet/Packet.h"
#include "inet/networklayer/contract/INetfilter.h"
#include "inet/networklayer/common/L3AddressResolver.h"
#include "inet/networklayer/ipv4/Ipv4.h"
#include "inet/networklayer/ipv4/Ipv4Header_m.h"
#include "inet/transportlayer/udp/UdpHeader_m.h"
using namespace omnetpp;
using namespace inet;

class Firewall : public cSimpleModule, public NetfilterBase::HookBase {
    Ipv4 *ipv4=nullptr;
    bool enabled=true, dnsTrafficEnabled=false, monitoringEnabled=false, responseEnabled=false;
    TrafficMonitor trafficMonitor;
    ThreatResponse response;
    cMessage *recoveryTimer=nullptr;
    std::map<Ipv4Address,std::set<int>> accessPolicy;
    std::map<Ipv4Address,std::string> deviceNames;
    std::map<std::string,long> deviceAllowed,deviceBlocked;
    Ipv4Address serverAddress;
    long allowedPackets=0,blockedPackets=0,allowedDNSQueries=0,allowedDNSResponses=0,blockedDNSPackets=0;
    long totalAnomalyAlerts=0,rateLimitedPackets=0,throttledDNSQueries=0,quarantineDrops=0,quarantineEvents=0,recoveredDevices=0;
    std::string lastAnomalyDevice="None",lastAnomalyReason="None",lastAnomalySeverity="-",lastAnomalyTime="-";
    std::string lastResponse="None";
    int lastAnomalyPackets=0,lastAnomalyDNS=0,lastAnomalyViolations=0;
    Ipv4Address getDeviceAddress(const char *name) {
        auto *host=getParentModule()->getSubmodule(name);
        if(!host) throw cRuntimeError("Device not found: %s",name);
        return L3AddressResolver().addressOf(host).toIpv4();
    }
    void addPolicy(const char *name,std::initializer_list<int> ports) {
        auto addr=getDeviceAddress(name);
        accessPolicy[addr]=std::set<int>(ports);
        deviceNames[addr]=name;
        deviceAllowed[name]=deviceBlocked[name]=0;
        trafficMonitor.registerDevice(name); response.registerDevice(name);
    }
    void loadPolicies() {
        addPolicy("camera",{5001}); addPolicy("sensor",{5002,5004});
        addPolicy("smartphone",{5003,5005}); addPolicy("alarm",{5004});
        addPolicy("laptop",{5003,5005});
        serverAddress=getDeviceAddress("cloudServer"); deviceNames[serverAddress]="cloudServer";
    }
    std::string getDeviceName(Ipv4Address a) const {
        auto i=deviceNames.find(a); return i==deviceNames.end()?"Unknown":i->second;
    }
    void logResponse(const std::string& device,const std::string& action) {
        lastResponse=device+": "+action;
        EV_WARN << "THREAT RESPONSE | Time: " << simTime() << " | Device: " << device << " | Action: " << action << "\n";
    }
    void recoverDevices() {
        for(const auto& entry:response.all()) {
            if(response.recover(entry.first,simTime())) {
                ++recoveredDevices; logResponse(entry.first,"ACCESS RESTORED");
            }
        }
    }
    void scheduleRecovery() {
        if(!recoveryTimer) return;
        bool found=false; simtime_t next=0;
        for(const auto& entry:response.all()) {
            const auto& s=entry.second;
            if(s.restricted && (!found || s.until<next)) { next=s.until; found=true; }
        }
        if(recoveryTimer->isScheduled()) cancelEvent(recoveryTimer);
        if(found) scheduleAt(next,recoveryTimer);
    }
    void checkAnomaly(const std::string& device) {
        if(!monitoringEnabled) return;
        auto r=trafficMonitor.analyze(device,simTime());
        if(!r.newAlert) return;
        ++totalAnomalyAlerts;
        lastAnomalyDevice=device; lastAnomalyReason=r.reason; lastAnomalySeverity=r.severity;
        lastAnomalyTime=simTime().str(); lastAnomalyPackets=r.packetCount;
        lastAnomalyDNS=r.dnsCount; lastAnomalyViolations=r.violationCount;
        EV_WARN << "TRAFFIC ANOMALY ALERT | Time: " << simTime() << " | Device: " << device
                << " | Packets: " << r.packetCount << " | DNS: " << r.dnsCount
                << " | Violations: " << r.violationCount << " | Reason: " << r.reason
                << " | Severity: " << r.severity << "\n";
    }
    Result drop(Ipv4Address source,int port,const std::string& reason,bool dns=false) {
        ++blockedPackets; ++deviceBlocked[getDeviceName(source)];
        if(dns) ++blockedDNSPackets;
        EV_WARN << "BLOCKED: " << getDeviceName(source) << " | Port: " << port << " | Reason: " << reason << "\n";
        return DROP;
    }
    Result violation(Ipv4Address source,int port,const std::string& reason,bool dns=false) {
        if(monitoringEnabled && accessPolicy.count(source)) {
            auto name=getDeviceName(source);
            trafficMonitor.recordViolation(name,simTime()); checkAnomaly(name);
            // Recheck without relying on an alert edge: persistent violations may trigger a new quarantine after expiry.
            if(responseEnabled && trafficMonitor.getDeviceStats(name).violationTimes.size() > static_cast<size_t>(par("violationThreshold").intValue())) {
                if(response.quarantine(name,simTime())) {
                    ++quarantineEvents; logResponse(name,"DEVICE QUARANTINED"); scheduleRecovery();
                }
            }
        }
        return drop(source,port,reason,dns);
    }
    Result allow(Ipv4Address source,int port,bool dnsQuery=false,bool dnsReply=false) {
        ++allowedPackets; ++deviceAllowed[getDeviceName(source)];
        if(dnsQuery) ++allowedDNSQueries;
        if(dnsReply) ++allowedDNSResponses;
        EV_INFO << "ALLOWED: " << getDeviceName(source) << " | Port: " << port << "\n";
        return ACCEPT;
    }
    Result enforce(Ipv4Address source,int port,bool dnsQuery) {
        if(responseEnabled) {
            auto name=getDeviceName(source);
            auto decision=response.check(name,dnsQuery,simTime());
            if(decision==ThreatResponse::DNS_LIMIT) {
                ++throttledDNSQueries; logResponse(name,"DNS THROTTLED"); return drop(source,port,"DNS rate limit",true);
            }
            if(decision==ThreatResponse::PACKET_LIMIT) {
                ++rateLimitedPackets; logResponse(name,"PACKET RATE LIMITED"); return drop(source,port,"Packet rate limit",dnsQuery);
            }
            if(decision==ThreatResponse::QUARANTINE) {
                ++quarantineDrops; return drop(source,port,"Device quarantined",dnsQuery);
            }
        }
        return allow(source,port,dnsQuery);
    }
protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        cSimpleModule::initialize(stage);
        if(stage==INITSTAGE_LOCAL) {
            enabled=par("enabled").boolValue(); dnsTrafficEnabled=par("dnsTrafficEnabled").boolValue();
            monitoringEnabled=par("monitoringEnabled").boolValue(); responseEnabled=par("responseEnabled").boolValue();
            if(responseEnabled && (!enabled || !monitoringEnabled)) throw cRuntimeError("Threat response requires enabled firewall and monitoring");
            trafficMonitor.configure(par("monitoringWindow").doubleValue(),par("packetThreshold").intValue(),par("dnsThreshold").intValue(),par("violationThreshold").intValue());
            response.configure(par("monitoringWindow").doubleValue(),par("packetThreshold").intValue(),par("dnsThreshold").intValue(),par("quarantineDuration").doubleValue());
            recoveryTimer=new cMessage("QuarantineRecovery");
            WATCH(enabled); WATCH(dnsTrafficEnabled); WATCH(monitoringEnabled); WATCH(responseEnabled);
            WATCH(allowedPackets); WATCH(blockedPackets); WATCH(allowedDNSQueries); WATCH(allowedDNSResponses); WATCH(blockedDNSPackets);
            WATCH(totalAnomalyAlerts); WATCH(lastAnomalyDevice); WATCH(lastAnomalyReason); WATCH(lastAnomalySeverity); WATCH(lastAnomalyTime);
            WATCH(lastAnomalyPackets); WATCH(lastAnomalyDNS); WATCH(lastAnomalyViolations);
            WATCH(rateLimitedPackets); WATCH(throttledDNSQueries); WATCH(quarantineDrops); WATCH(quarantineEvents); WATCH(recoveredDevices); WATCH(lastResponse);
        }
        if(stage==NUM_INIT_STAGES-1) {
            auto *gateway=getParentModule()->getSubmodule("gateway");
            if(!gateway) throw cRuntimeError("Gateway not found");
            ipv4=check_and_cast<Ipv4*>(gateway->getModuleByPath(".ipv4.ip"));
            loadPolicies(); ipv4->registerHook(0,this);
            EV_INFO << "FIREWALL STARTED | Monitoring: " << monitoringEnabled << " | Response: " << responseEnabled << "\n";
        }
    }
    Result datagramPreRoutingHook(Packet *packet) override {
        Enter_Method("datagramPreRoutingHook");
        auto ip=packet->peekAtFront<Ipv4Header>();
        auto source=ip->getSrcAddress(), destination=ip->getDestAddress();
        if(!enabled) return allow(source,-1);
        bool known=accessPolicy.count(source)>0;
        bool knownDestination=accessPolicy.count(destination)>0;
        if(responseEnabled) recoverDevices();
        if(ip->getProtocolId()!=17 || ip->getFragmentOffset()!=0 || ip->getMoreFragments()) {
            if(responseEnabled && known && response.quarantined(getDeviceName(source),simTime())) {
                response.countQuarantineDrop(getDeviceName(source)); ++quarantineDrops; return drop(source,-1,"Device quarantined");
            }
            return violation(source,-1,"Unauthorized protocol or fragmented packet");
        }
        auto udp=packet->peekDataAt<UdpHeader>(ip->getChunkLength());
        int sp=udp->getSourcePort(), dp=udp->getDestinationPort();
        bool dns=dp==53 || sp==53 || dp==1053;
        if(monitoringEnabled && known) {
            trafficMonitor.recordPacket(getDeviceName(source),dp==53,simTime()); checkAnomaly(getDeviceName(source));
        }
        // Quarantine gateway traffic in both directions; do not count response drops as access violations.
        if(responseEnabled) {
            std::string restricted;
            if(known && response.quarantined(getDeviceName(source),simTime())) restricted=getDeviceName(source);
            else if(knownDestination && response.quarantined(getDeviceName(destination),simTime())) restricted=getDeviceName(destination);
            if(!restricted.empty()) {
                response.countQuarantineDrop(restricted); ++quarantineDrops; return drop(source,dp,"Device quarantined",dns);
            }
        }
        if(dp==53) {
            if(!dnsTrafficEnabled || !known || destination!=serverAddress || sp!=1053)
                return violation(source,dp,"Unauthorized DNS query",true);
            return enforce(source,dp,true);
        }
        if(sp==53 || dp==1053) {
            if(!dnsTrafficEnabled || source!=serverAddress || !knownDestination || sp!=53 || dp!=1053)
                return violation(source,dp,"Unauthorized DNS response",true);
            return allow(source,dp,false,true);
        }
        if(destination!=serverAddress || !known || !accessPolicy.at(source).count(dp))
            return violation(source,dp,"Unauthorized destination or service");
        return enforce(source,dp,false);
    }
    Result datagramForwardHook(Packet*) override {return ACCEPT;}
    Result datagramPostRoutingHook(Packet*) override {return ACCEPT;}
    Result datagramLocalInHook(Packet*) override {return ACCEPT;}
    Result datagramLocalOutHook(Packet*) override {return ACCEPT;}
    void handleMessage(cMessage *msg) override {
        if(msg!=recoveryTimer) throw cRuntimeError("Unexpected firewall message");
        recoverDevices(); scheduleRecovery();
    }
    void refreshDisplay() const override {
        std::string status=std::string("Firewall: ")+(enabled?"ON":"OFF")+" | DNS: "+(dnsTrafficEnabled?"ON":"OFF")
            +"\nAllowed: "+std::to_string(allowedPackets)+" | Blocked: "+std::to_string(blockedPackets)
            +"\nDNS Q/R: "+std::to_string(allowedDNSQueries)+" / "+std::to_string(allowedDNSResponses)
            +" | Drops: "+std::to_string(blockedDNSPackets)
            +"\nMonitor: "+(monitoringEnabled?"ON":"OFF")+" | Alerts: "+std::to_string(totalAnomalyAlerts)
            +"\nResponse: "+(responseEnabled?"ON":"OFF")
            +"\nRate drops: "+std::to_string(rateLimitedPackets)+" | DNS: "+std::to_string(throttledDNSQueries)
            +"\nQuarantine drops: "+std::to_string(quarantineDrops)
            +"\nQuarantines: "+std::to_string(quarantineEvents)+" | Restored: "+std::to_string(recoveredDevices);
        auto *canvas = getParentModule()->getCanvas();
        if (canvas->getFigure("securityFirewallPanel")) {
            auto text = [&](const std::string& name, double x, double y,
                            const std::string& value, bool right, bool bold, const char *color) {
                auto *fig = dynamic_cast<cTextFigure *>(canvas->getFigure(name.c_str()));
                if (!fig) {
                    fig = new cTextFigure(name.c_str());
                    fig->setPosition(cFigure::Point(x,y));
                    fig->setAnchor(right ? cFigure::ANCHOR_NE : cFigure::ANCHOR_NW);
                    fig->setFont(cFigure::Font("Arial", 15, bold ? cFigure::FONT_BOLD : 0));
                    fig->setColor(cFigure::Color(color));
                    canvas->addFigure(fig);
                }
                fig->setText(value.c_str());
            };
            auto row = [&](const char *key, double y, const char *label, const std::string& value) {
                text(std::string("fw_")+key+"_label",1008,y,label,false,false,"#334155");
                text(std::string("fw_")+key+"_value",1322,y,value,true,true,"#1E3A5F");
            };
            row("state",76,"Firewall / DNS",std::string(enabled?"ON":"OFF")+" / "+(dnsTrafficEnabled?"ON":"OFF"));
            row("allow",99,"Allowed packets",std::to_string(allowedPackets));
            row("block",122,"Blocked packets",std::to_string(blockedPackets));
            row("dns",145,"DNS queries / replies",std::to_string(allowedDNSQueries)+" / "+std::to_string(allowedDNSResponses));
            row("dnsDrop",168,"DNS packet drops",std::to_string(blockedDNSPackets));
            text("fw_monitor_heading",1008,199,"TRAFFIC MONITORING",false,true,"#1E3A5F");
            row("monitor",226,"Monitor / alerts",std::string(monitoringEnabled?"ON":"OFF")+" / "+std::to_string(totalAnomalyAlerts));
            text("fw_response_heading",1008,257,"AUTOMATIC RESPONSE",false,true,"#1E3A5F");
            row("response",284,"Response",responseEnabled?"ON":"OFF");
            row("rate",307,"Rate-limited packets",std::to_string(rateLimitedPackets));
            row("throttle",330,"DNS throttled",std::to_string(throttledDNSQueries));
            row("qdrop",353,"Quarantine drops",std::to_string(quarantineDrops));
            row("qevent",376,"Quarantines / restored",std::to_string(quarantineEvents)+" / "+std::to_string(recoveredDevices));
            text("fw_latest_heading",1008,407,"LATEST EVENTS (hover for details)",false,true,"#1E3A5F");
            text("fw_latest_anomaly",1008,433,"Anomaly device: "+lastAnomalyDevice,false,false,"#334155");
            std::string shortResponse = lastResponse;
            if (shortResponse.size()>35) shortResponse=shortResponse.substr(0,32)+"...";
            text("fw_latest_response",1008,456,shortResponse,false,false,"#991B1B");
            getDisplayString().setTagArg("t",0,"");
        } else {
            getDisplayString().setTagArg("t",0,status.c_str());
        }
        getDisplayString().setTagArg("t",1,"t");
        getDisplayString().setTagArg("t",2,"#1E3A5F");
        std::string tip=status+"\nLatest anomaly: "+lastAnomalyDevice+" / "+lastAnomalyReason+"\nLatest response: "+lastResponse;
        for(const auto& e:response.all()) tip+="\n"+e.first+": "+(response.quarantined(e.first,simTime())?"QUARANTINED":"ACCESS ACTIVE");
        getDisplayString().setTagArg("tt",0,tip.c_str());
    }
    void finish() override {
        recordScalar("allowedPackets",allowedPackets); recordScalar("blockedPackets",blockedPackets);
        recordScalar("totalPackets",allowedPackets+blockedPackets);
        recordScalar("allowedDNSQueries",allowedDNSQueries); recordScalar("allowedDNSResponses",allowedDNSResponses); recordScalar("blockedDNSPackets",blockedDNSPackets);
        recordScalar("totalAnomalyAlerts",totalAnomalyAlerts); recordScalar("rateLimitedPackets",rateLimitedPackets);
        recordScalar("throttledDNSQueries",throttledDNSQueries); recordScalar("quarantineDrops",quarantineDrops);
        recordScalar("quarantineEvents",quarantineEvents); recordScalar("recoveredDevices",recoveredDevices);
        for(const auto& e:deviceAllowed) recordScalar((e.first+"_allowed").c_str(),e.second);
        for(const auto& e:deviceBlocked) recordScalar((e.first+"_blocked").c_str(),e.second);
        for(const auto& e:trafficMonitor.getAllStats()) {
            recordScalar((e.first+"_monitoredPackets").c_str(),e.second.totalPackets);
            recordScalar((e.first+"_monitoredDNSQueries").c_str(),e.second.totalDNSQueries);
            recordScalar((e.first+"_monitoredViolations").c_str(),e.second.totalViolations);
            recordScalar((e.first+"_anomalyEvents").c_str(),e.second.anomalyEvents);
        }
        for(const auto& e:response.all()) {
            recordScalar((e.first+"_rateDrops").c_str(),e.second.packetDrops);
            recordScalar((e.first+"_dnsThrottleDrops").c_str(),e.second.dnsDrops);
            recordScalar((e.first+"_quarantineDrops").c_str(),e.second.quarantineDrops);
            recordScalar((e.first+"_quarantines").c_str(),e.second.quarantines);
            recordScalar((e.first+"_recoveries").c_str(),e.second.recoveries);
        }
        EV_INFO << "THREAT RESPONSE SUMMARY | Rate drops: " << rateLimitedPackets << " | DNS throttled: " << throttledDNSQueries << " | Quarantines: " << quarantineEvents << " | Restored: " << recoveredDevices << "\n";
        if(ipv4 && isRegisteredHook(ipv4)) ipv4->unregisterHook(this);
    }
public:
    ~Firewall() override { if(recoveryTimer) cancelAndDelete(recoveryTimer); }
};
Define_Module(Firewall);
