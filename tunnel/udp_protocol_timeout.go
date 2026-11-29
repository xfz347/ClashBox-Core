package tunnel

import (
	"encoding/binary"
	"time"
)

// UDP 按协议分类空闲超时（移植自 ProjectClash clash_udp_timeout.go）。
// DNS/NTP/STUN 空闲 10s 即回收 NAT 会话，QUIC/DTLS 30s，其余保持 udpTimeout(60s)。
// UDP 会话缓冲与 NAT 表项是 :vpn 内存驻留的重要构成，分类超时直接降低空闲驻留。

const (
	udpProtoDNS  = "DNS"
	udpProtoNTP  = "NTP"
	udpProtoDTLS = "DTLS"
	udpProtoSTUN = "STUN"
	udpProtoQUIC = "QUIC"
)

var udpPortProtocols = map[uint16]string{
	53:   udpProtoDNS,
	123:  udpProtoNTP,
	3478: udpProtoSTUN,
	443:  udpProtoQUIC,
}

var udpProtocolTimeouts = map[string]time.Duration{
	udpProtoDNS:  10 * time.Second,
	udpProtoNTP:  10 * time.Second,
	udpProtoSTUN: 10 * time.Second,
	udpProtoQUIC: 30 * time.Second,
	udpProtoDTLS: 30 * time.Second,
}

func isDTLSRecord(datagram []byte) bool {
	if len(datagram) < 13 {
		return false
	}
	switch datagram[0] {
	case 20, 21, 22, 23, 25:
	default:
		return false
	}
	return datagram[1] == 0xfe && (datagram[2] == 0xff || datagram[2] == 0xfd)
}

func udpFlowTimeout(classified string, datagram []byte, port uint16) time.Duration {
	protocol := classified
	if protocol == "" && isDTLSRecord(datagram) {
		protocol = udpProtoDTLS
	}
	if protocol == "" {
		protocol = udpPortProtocols[port]
	}
	if timeout, ok := udpProtocolTimeouts[protocol]; ok {
		return timeout
	}
	return 0
}

func udpSessionTimeout(classified string, firstDatagram []byte, port uint16) time.Duration {
	if timeout := udpFlowTimeout(classified, firstDatagram, port); timeout > 0 {
		return timeout
	}
	return udpTimeout
}

// classifyDatagram 识别 UDP 首包协议：QUIC v1/v2/draft(long header) 与
// STUN(RFC 5389/8489 magic cookie + 长度自洽校验)。

const (
	quicVersion1 = 0x00000001
	quicVersion2 = 0x6b3343cf
)

const stunMagicCookie = 0x2112A442

func classifyDatagram(b []byte) string {
	if len(b) >= 1200 && b[0]&0xc0 == 0xc0 {
		version := binary.BigEndian.Uint32(b[1:5])
		packetType := (b[0] & 0x30) >> 4
		switch {
		case version == quicVersion1 && packetType == 0,
			version == quicVersion2 && packetType == 1,
			version&0xffffff00 == 0xff000000 && packetType == 0:
			return udpProtoQUIC
		}
	}
	if len(b) >= 20 && b[0]&0xc0 == 0 && binary.BigEndian.Uint32(b[4:8]) == stunMagicCookie {
		if length := int(binary.BigEndian.Uint16(b[2:4])); length%4 == 0 && 20+length == len(b) {
			return udpProtoSTUN
		}
	}
	return ""
}
