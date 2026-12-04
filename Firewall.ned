simple Firewall
{
    parameters:
        bool enabled = default(true);
        bool dnsTrafficEnabled = default(false);
        bool monitoringEnabled = default(false);
        double monitoringWindow @unit(s) = default(5s);
        int packetThreshold = default(30);
        int dnsThreshold = default(10);
        int violationThreshold = default(5);
        bool responseEnabled = default(false);
        double quarantineDuration @unit(s) = default(10s);
        @class(Firewall);
        @display("i=block/control");
}
