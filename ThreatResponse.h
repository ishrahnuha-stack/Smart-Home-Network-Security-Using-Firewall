#ifndef THREAT_RESPONSE_H
#define THREAT_RESPONSE_H
#include <omnetpp.h>
#include <map>
#include <deque>
#include <string>

// Per-device rolling limits on accepted traffic, not attempted traffic.
class ThreatResponse {
public:
    using Time = omnetpp::simtime_t;
    enum Decision { ALLOW, PACKET_LIMIT, DNS_LIMIT, QUARANTINE };
    struct State {
        std::deque<Time> packets, dns;
        Time until = 0;
        bool restricted = false;
        long packetDrops=0, dnsDrops=0, quarantineDrops=0, quarantines=0, recoveries=0;
    };
private:
    std::map<std::string, State> states;
    Time window=5, duration=10;
    int packetLimit=30, dnsLimit=10;
    void prune(std::deque<Time>& q, Time now) {
        while (!q.empty() && now-q.front()>=window) q.pop_front();
    }
public:
    void configure(double w, int p, int d, double q) {
        if(w<=0 || p<=0 || d<=0 || q<=0) throw omnetpp::cRuntimeError("Invalid response limits");
        window=w; packetLimit=p; dnsLimit=d; duration=q;
    }
    void registerDevice(const std::string& name) { states.emplace(name,State()); }
    bool recover(const std::string& name, Time now) {
        auto& s=states[name];
        if(s.restricted && now>=s.until) {
            s.restricted=false; ++s.recoveries; return true;
        }
        return false;
    }
    bool quarantined(const std::string& name, Time now) const {
        auto i=states.find(name);
        return i!=states.end() && i->second.restricted && now<i->second.until;
    }
    bool quarantine(const std::string& name, Time now) {
        auto& s=states[name];
        if(name=="alarm" || quarantined(name,now)) return false;
        s.restricted=true; s.until=now+duration; ++s.quarantines; return true;
    }
    Decision check(const std::string& name, bool isDNS, Time now) {
        auto& s=states[name];
        if(quarantined(name,now)) { ++s.quarantineDrops; return QUARANTINE; }
        prune(s.packets,now); prune(s.dns,now);
        if(isDNS && s.dns.size()>=static_cast<size_t>(dnsLimit)) { ++s.dnsDrops; return DNS_LIMIT; }
        if(s.packets.size()>=static_cast<size_t>(packetLimit)) { ++s.packetDrops; return PACKET_LIMIT; }
        s.packets.push_back(now);
        if(isDNS) s.dns.push_back(now);
        return ALLOW;
    }
    void countQuarantineDrop(const std::string& name) { ++states[name].quarantineDrops; }
    const std::map<std::string,State>& all() const { return states; }
};
#endif
