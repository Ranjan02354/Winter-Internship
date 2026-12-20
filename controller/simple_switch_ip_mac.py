# simple_switch_ip_mac.py
# Ryu OpenFlow 1.3 Learning Switch with IP and MAC Blocking

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import DEAD_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3

from ryu.lib.packet import packet
from ryu.lib.packet import ethernet
from ryu.lib.packet import ether_types

from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from webob import Response
import json


class SimpleSwitch13(app_manager.RyuApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    _CONTEXTS = {
        'wsgi': WSGIApplication
    }

    def __init__(self, *args, **kwargs):
        super(SimpleSwitch13, self).__init__(*args, **kwargs)

        self.mac_to_port = {}
        self.datapaths = {}

        # Persistent block lists
        self.blocked_ips = set()
        self.blocked_macs = set()

        wsgi = kwargs['wsgi']
        wsgi.register(IPMACController, {'ryu_app': self})

    # ---------------- Switch connection ---------------- #

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):

        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath

        self.logger.info("Switch connected: %s", datapath.id)

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Table miss: send unknown packets to controller
        match = parser.OFPMatch()

        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]

        self.add_flow(datapath, 0, match, actions)

        # Reinstall blocks if switch reconnects
        for ip in self.blocked_ips:
            self.install_ip_block(datapath, ip)

        for mac in self.blocked_macs:
            self.install_mac_block(datapath, mac)

    @set_ev_cls(
        ofp_event.EventOFPStateChange,
        [MAIN_DISPATCHER, DEAD_DISPATCHER]
    )
    def state_change_handler(self, ev):

        datapath = ev.datapath

        if ev.state == MAIN_DISPATCHER:
            self.datapaths[datapath.id] = datapath

        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(datapath.id, None)

    # ---------------- Flow installation ---------------- #

    def add_flow(self, datapath, priority, match, actions):

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = []

        if actions:
            instructions = [
                parser.OFPInstructionActions(
                    ofproto.OFPIT_APPLY_ACTIONS,
                    actions
                )
            ]

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions
        )

        datapath.send_msg(mod)

    # ---------------- Normal learning switch ---------------- #

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):

        msg = ev.msg
        datapath = msg.datapath

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            return

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst = eth.dst
        src = eth.src

        dpid = datapath.id

        self.mac_to_port.setdefault(dpid, {})

        self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [
            parser.OFPActionOutput(out_port)
        ]

        # Install learned forwarding flow
        if out_port != ofproto.OFPP_FLOOD:

            match = parser.OFPMatch(
                in_port=in_port,
                eth_src=src,
                eth_dst=dst
            )

            self.add_flow(
                datapath,
                1,
                match,
                actions
            )

        # Forward the packet that triggered PacketIn
        data = None

        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data
        )

        datapath.send_msg(out)

    # ---------------- IP Blocking ---------------- #

    def install_ip_block(self, datapath, ip):

        parser = datapath.ofproto_parser

        # Block packets originating from this IPv4 host
        match_src = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_src=ip
        )

        self.add_flow(
            datapath,
            100,
            match_src,
            []
        )

        # Block packets destined for this IPv4 host
        match_dst = parser.OFPMatch(
            eth_type=ether_types.ETH_TYPE_IP,
            ipv4_dst=ip
        )

        self.add_flow(
            datapath,
            100,
            match_dst,
            []
        )

    def block_ip(self, ip):

        self.blocked_ips.add(ip)

        for datapath in self.datapaths.values():
            self.install_ip_block(datapath, ip)

        self.logger.info("Blocked IPv4 address %s", ip)

    # ---------------- MAC Blocking ---------------- #

    def install_mac_block(self, datapath, mac):

        parser = datapath.ofproto_parser

        # Block frames originating from this MAC
        match_src = parser.OFPMatch(
            eth_src=mac
        )

        self.add_flow(
            datapath,
            110,
            match_src,
            []
        )

        # Block frames destined for this MAC
        match_dst = parser.OFPMatch(
            eth_dst=mac
        )

        self.add_flow(
            datapath,
            110,
            match_dst,
            []
        )

    def block_mac(self, mac):

        mac = mac.lower()
        self.blocked_macs.add(mac)

        for datapath in self.datapaths.values():
            self.install_mac_block(datapath, mac)

        self.logger.info("Blocked MAC address %s", mac)


# ---------------- REST API ---------------- #

class IPMACController(ControllerBase):

    def __init__(self, req, link, data, **config):

        super(IPMACController, self).__init__(
            req, link, data, **config
        )

        self.ryu_app = data['ryu_app']

    @route('block_ip', '/block_ip', methods=['POST'])
    def block_ip(self, req, **kwargs):

        try:
            data = json.loads(req.body)
            ip = data.get('ip')

            if not ip:
                return Response(
                    status=400,
                    body=json.dumps({"error": "Missing IP"}),
                    content_type='application/json'
                )

            self.ryu_app.block_ip(ip)

            return Response(
                status=200,
		charset='utf-8',
                body=json.dumps({
                    "status": "blocked",
                    "ip": ip
                }),
                content_type='application/json'
            )

        except Exception as e:

            return Response(
                status=500,
                body=json.dumps({"error": str(e)}),
                content_type='application/json'
            )

    @route('block_mac', '/block_mac', methods=['POST'])
    def block_mac(self, req, **kwargs):

        try:
            data = json.loads(req.body)
            mac = data.get('mac')

            if not mac:
                return Response(
                    status=400,
                    body=json.dumps({"error": "Missing MAC"}),
                    content_type='application/json'
                )

            self.ryu_app.block_mac(mac)

            return Response(
                status=200,
                body=json.dumps({
                    "status": "blocked",
                    "mac": mac
                }),
                content_type='application/json'
            )

        except Exception as e:

            return Response(
                status=500,
                body=json.dumps({"error": str(e)}),
                content_type='application/json'
            )

