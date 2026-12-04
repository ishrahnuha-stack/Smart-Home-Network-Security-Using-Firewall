import inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator;
import inet.node.inet.StandardHost;
import inet.node.inet.Router;
import inet.node.ethernet.EthernetSwitch;
import inet.node.ethernet.Eth100M;

network SmartHomeNetwork
{
    @display("bgb=1200,650");

    submodules:

        configurator: Ipv4NetworkConfigurator {
            @display("p=100,70");
        }

        cloudServer: StandardHost {
            @display("p=500,80;i=device/server;t=Cloud Server");
        }

        threatServer: StandardHost {
            @display("p=900,80;i=device/server;t=Threat Server");
        }

        gateway: Router {
            @display("p=500,220;i=abstract/router");
        }

        firewall: Firewall {
            @display("p=850,230;i=block/control");
        }

        homeSwitch: EthernetSwitch {
            @display("p=500,350;i=device/switch");
        }

        camera: StandardHost {
            @display("p=120,500;i=device/pc;t=Allowed: 5001\nRestricted: 5002/5003/5004/5005");
        }

        sensor: StandardHost {
            @display("p=340,500;i=device/pc;t=Allowed: 5002/5004\nRestricted: 5001/5003/5005");
        }

        smartphone: StandardHost {
            @display("p=560,500;i=device/cellphone;t=Allowed: 5003/5005\nRestricted: 5001/5002/5004");
        }

        alarm: StandardHost {
            @display("p=780,500;i=device/pc;t=Allowed: 5004\nRestricted: 5001/5002/5003/5005");
        }

        laptop: StandardHost {
            @display("p=1000,500;i=device/laptop;t=Allowed: 5003/5005\nRestricted: 5001/5002/5004");
        }

    connections:

        camera.ethg++ <--> Eth100M <--> homeSwitch.ethg++;

        sensor.ethg++ <--> Eth100M <--> homeSwitch.ethg++;

        smartphone.ethg++ <--> Eth100M <--> homeSwitch.ethg++;

        alarm.ethg++ <--> Eth100M <--> homeSwitch.ethg++;

        laptop.ethg++ <--> Eth100M <--> homeSwitch.ethg++;

        homeSwitch.ethg++ <--> Eth100M <--> gateway.ethg++;

        gateway.ethg++ <--> Eth100M <--> cloudServer.ethg++;

        gateway.ethg++ <--> Eth100M <--> threatServer.ethg++;
}