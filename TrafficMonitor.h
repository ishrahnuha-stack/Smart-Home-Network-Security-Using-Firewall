#ifndef TRAFFIC_MONITOR_H
#define TRAFFIC_MONITOR_H

#include <omnetpp.h>
#include <string>
#include <map>
#include <deque>

using namespace omnetpp;

class TrafficMonitor
{
public:

    struct DeviceStats
    {
        long totalPackets = 0;
        long totalDNSQueries = 0;
        long totalViolations = 0;

        long anomalyEvents = 0;

        std::deque<simtime_t> packetTimes;
        std::deque<simtime_t> dnsTimes;
        std::deque<simtime_t> violationTimes;

        bool packetAlert = false;
        bool dnsAlert = false;
        bool violationAlert = false;

        std::string status = "NORMAL";
    };

    struct DetectionResult
    {
        bool abnormal = false;
        bool newAlert = false;

        int packetCount = 0;
        int dnsCount = 0;
        int violationCount = 0;

        std::string reason = "Normal traffic";
        std::string severity = "LOW";
    };

private:

    std::map<std::string, DeviceStats> devices;

    simtime_t windowSize = 5;

    int packetThreshold = 30;
    int dnsThreshold = 10;
    int violationThreshold = 5;

    long totalAlerts = 0;

    // Remove events outside the time window

    void cleanWindow(
        std::deque<simtime_t>& events,
        simtime_t now)
    {
        while (!events.empty() &&
               now - events.front() >= windowSize)
        {
            events.pop_front();
        }
    }

public:

    // Configure monitoring thresholds

    void configure(
        double window,
        int packets,
        int dns,
        int violations)
    {
        if (window <= 0 || packets <= 0 ||
            dns <= 0 || violations <= 0)
        {
            throw cRuntimeError(
                "Invalid traffic monitoring thresholds");
        }

        windowSize = window;

        packetThreshold = packets;
        dnsThreshold = dns;
        violationThreshold = violations;
    }

    // Register smart home device

    void registerDevice(const std::string& name)
    {
        devices.emplace(name, DeviceStats());
    }

    // Record incoming packet

    void recordPacket(
        const std::string& device,
        bool isDNS,
        simtime_t now)
    {
        auto& stats = devices[device];

        stats.totalPackets++;
        stats.packetTimes.push_back(now);

        cleanWindow(stats.packetTimes, now);

        if (isDNS)
        {
            stats.totalDNSQueries++;
            stats.dnsTimes.push_back(now);

            cleanWindow(stats.dnsTimes, now);
        }
    }

    // Record unauthorized access attempt

    void recordViolation(
        const std::string& device,
        simtime_t now)
    {
        auto& stats = devices[device];

        stats.totalViolations++;
        stats.violationTimes.push_back(now);

        cleanWindow(stats.violationTimes, now);
    }

    // Analyze current device behavior

    DetectionResult analyze(
        const std::string& device,
        simtime_t now)
    {
        auto& stats = devices[device];

        cleanWindow(stats.packetTimes, now);
        cleanWindow(stats.dnsTimes, now);
        cleanWindow(stats.violationTimes, now);

        DetectionResult result;

        result.packetCount =
            stats.packetTimes.size();

        result.dnsCount =
            stats.dnsTimes.size();

        result.violationCount =
            stats.violationTimes.size();

        bool packetAnomaly =
            result.packetCount > packetThreshold;

        bool dnsAnomaly =
            result.dnsCount > dnsThreshold;

        bool violationAnomaly =
            result.violationCount > violationThreshold;

        result.newAlert =
            (packetAnomaly && !stats.packetAlert) ||
            (dnsAnomaly && !stats.dnsAlert) ||
            (violationAnomaly && !stats.violationAlert);

        stats.packetAlert = packetAnomaly;
        stats.dnsAlert = dnsAnomaly;
        stats.violationAlert = violationAnomaly;

        if (packetAnomaly)
        {
            result.abnormal = true;
            result.reason = "Excessive packet transmission";
            result.severity = "HIGH";
        }

        if (dnsAnomaly)
        {
            if (result.abnormal)
                result.reason += " + ";
            else
                result.reason = "";

            result.abnormal = true;
            result.reason += "Excessive DNS queries";
            result.severity = "HIGH";
        }

        if (violationAnomaly)
        {
            if (result.abnormal)
                result.reason += " + ";
            else
                result.reason = "";

            result.abnormal = true;
            result.reason += "Repeated unauthorized access";

            if (result.severity != "HIGH")
                result.severity = "MEDIUM";
        }

        if (result.abnormal)
        {
            stats.status = "ABNORMAL";

            if (result.newAlert)
            {
                stats.anomalyEvents++;
                totalAlerts++;
            }
        }
        else
        {
            stats.status = "NORMAL";
        }

        return result;
    }

    // Retrieve individual device statistics

    DeviceStats getDeviceStats(
        const std::string& device) const
    {
        auto it = devices.find(device);

        if (it != devices.end())
            return it->second;

        return DeviceStats();
    }

    // Retrieve all device statistics

    const std::map<std::string, DeviceStats>&
    getAllStats() const
    {
        return devices;
    }

    long getTotalAlerts() const
    {
        return totalAlerts;
    }
};

#endif
