#!/usr/bin/python

from mininet.net import Mininet
from mininet.topo import Topo
from mininet.node import OVSSwitch, RemoteController
from mininet.cli import CLI
from mininet.log import setLogLevel
import sys


class MyTopo(Topo):

    def build(self):

        s1 = self.addSwitch('s1', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', protocols='OpenFlow13')
        s3 = self.addSwitch('s3', protocols='OpenFlow13')

        #Use for a loop
        h1 = self.addHost('h1', ip='10.0.0.1/24')
        h2 = self.addHost('h2', ip='10.0.0.2/24')
        h3 = self.addHost('h3', ip='10.0.0.3/24')
        h4 = self.addHost('h4', ip='10.0.0.4/24')
        h5 = self.addHost('h5', ip='10.0.0.5/24')
        h6 = self.addHost('h6', ip='10.0.0.6/24')

        self.addLink(h1, s1)
        self.addLink(h2, s1)

        self.addLink(h3, s2)
        self.addLink(h4, s2)

        self.addLink(h5, s3)
        self.addLink(h6, s3)

        self.addLink(s1, s2)
        self.addLink(s2, s3)


if __name__ == '__main__':

    setLogLevel('info')

    mode = 'standalone'

    if len(sys.argv) > 1:
        mode = sys.argv[1]

    net = Mininet(
        topo=MyTopo(),
        controller=None,
        switch=OVSSwitch,
        autoSetMacs=True
    )

    if mode == 'ryu':

        net.addController(
            'c0',
            controller=RemoteController,
            ip='127.0.0.1',
            port=6653
        )

        for switch in net.switches:
            switch.failMode = 'secure'

    else:

        for switch in net.switches:
            switch.failMode = 'standalone'

    net.start()

    print("Network mode:", mode)

    CLI(net)

    net.stop()
