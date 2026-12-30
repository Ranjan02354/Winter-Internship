#!/usr/bin/env python2

from mininet.net import Mininet
from mininet.node import Node, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info


class LinuxRouter(Node):

    def config(self, **params):
        result = super(LinuxRouter, self).config(**params)

        # Allow router to forward IPv4 packets.
        self.cmd('sysctl -w net.ipv4.ip_forward=1')

        return result


def run():

    net = Mininet(
        controller=None,
        switch=OVSSwitch,
        build=False,
        autoSetMacs=True
    )

    router = net.addHost(
        'r1',
        cls=LinuxRouter,
        ip=None
    )

    #three switches and their subnets.
    for subnet in range(1, 4):

        switch = net.addSwitch(
            's%d' % subnet,
            failMode='standalone'
        )

        # Connecting switch to the Linux router.
        router_link = net.addLink(router, switch)

        # Assign the router's interface address.
        router.setIP(
            '10.0.%d.1/24' % subnet,
            intf=router_link.intf1
        )

        # Create 10 hosts in each subnet.
        for number in range(1, 11):

            host_number = (subnet - 1) * 10 + number

            host = net.addHost(
                'h%d' % host_number,
                ip='10.0.%d.%d/24' % (subnet, number + 1),
                defaultRoute='via 10.0.%d.1' % subnet
            )

            net.addLink(host, switch)

    try:
        net.build()
        net.start()

        info('\n*** QoS testbed started\n')
        info('*** Subnet 1: h1-h10,  10.0.1.0/24\n')
        info('*** Subnet 2: h11-h20, 10.0.2.0/24\n')
        info('*** Subnet 3: h21-h30, 10.0.3.0/24\n')

        CLI(net)

    finally:
        net.stop()


if __name__ == '__main__':
    setLogLevel('info')
    run()
