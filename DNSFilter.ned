import inet.applications.contract.IApp;
simple DNSFilter like IApp
{
    parameters:
        bool isServer = default(false);
        bool filteringEnabled = default(true);
        bool blacklistEnabled = default(true);
        bool automaticEnabled = default(true);
        bool domainPolicyEnabled = default(true);
        int riskThreshold = default(60);
        string blacklistFile = default("blacklist.txt");
        string deviceName = default("");
        string serverAddress = default("cloudServer");
        string normalDomain = default("camera-cloud.example");
        string threatDomain = default("");
        string unknownThreatDomain = default("");
        string benignTestDomain = default("");
        int localPort = default(1053);
        int destPort = default(53);
        double startTime @unit(s) = default(6s);
        double queryTimeout @unit(s) = default(2s);
        double sendInterval @unit(s) = default(2s);
        double threatStartTime @unit(s) = default(15s);
        double threatStopTime @unit(s) = default(25s);
        @class(DNSFilter);
        @display("i=block/app");
    gates:
        input socketIn;
        output socketOut;
}
