package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	mdnsMulticastAddr  = "224.0.0.251"
	mdns6MulticastAddr = "ff02::fb"
	mdnsDefaultPort    = 5353
	mdnsMaxPacketSize  = 4096
	mdnsCastService    = "_googlecast._tcp.local"
	mdnsMetaService    = "_services._dns-sd._udp.local"

	dnsTypeA    uint16 = 1
	dnsTypePTR  uint16 = 12
	dnsTypeTXT  uint16 = 16
	dnsTypeAAAA uint16 = 28
	dnsTypeSRV  uint16 = 33
	dnsTypeANY  uint16 = 255
	dnsClassIN  uint16 = 1
)

type mdnsQuestion struct {
	Name            string
	QType           uint16
	QClass          uint16
	UnicastResponse bool
}

type mdnsRR struct {
	Name   string
	Type   uint16
	Class  uint16
	TTL    uint32
	RData  []byte
	Target string   // decoded name for PTR / SRV
	Port   uint16   // decoded port for SRV
	TXTs   []string // decoded TXT strings
}

type mdnsMessage struct {
	ID        uint16
	IsQuery   bool
	Questions []mdnsQuestion
	Records   []mdnsRR
}

type cachedCastRecord struct {
	InstanceName string
	HostName     string
	Port         uint16
	TXTStrings   []string
	FetchedAt    time.Time
}

func readDNSName(pkt []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(pkt) {
		return "", 0, fmt.Errorf("offset out of range")
	}
	var labels []string
	cur := offset
	nextAfter := -1
	jumps := 0
	totalLen := 0

	for {
		if cur >= len(pkt) {
			return "", 0, fmt.Errorf("truncated DNS name")
		}
		l := int(pkt[cur])
		if l == 0 {
			if nextAfter < 0 {
				nextAfter = cur + 1
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, fmt.Errorf("truncated DNS pointer")
			}
			ptr := int(binary.BigEndian.Uint16(pkt[cur:cur+2]) & 0x3FFF)
			if ptr >= len(pkt) {
				return "", 0, fmt.Errorf("invalid DNS pointer")
			}
			if nextAfter < 0 {
				nextAfter = cur + 2
			}
			jumps++
			if jumps > 16 {
				return "", 0, fmt.Errorf("DNS compression loop")
			}
			cur = ptr
			continue
		}
		if l&0xC0 != 0 {
			return "", 0, fmt.Errorf("unsupported DNS label flags")
		}
		if l > 63 || cur+1+l > len(pkt) {
			return "", 0, fmt.Errorf("invalid DNS label length")
		}
		totalLen += l + 1
		if totalLen > 255 {
			return "", 0, fmt.Errorf("DNS name too long")
		}
		labels = append(labels, strings.ToLower(string(pkt[cur+1:cur+1+l])))
		cur += 1 + l
	}
	return strings.Join(labels, "."), nextAfter, nil
}

func writeDNSName(buf *bytes.Buffer, name string) {
	name = strings.Trim(strings.TrimSpace(name), ".")
	if name != "" {
		for _, lbl := range strings.Split(name, ".") {
			if lbl == "" {
				continue
			}
			if len(lbl) > 63 {
				lbl = lbl[:63]
			}
			buf.WriteByte(byte(len(lbl)))
			buf.WriteString(lbl)
		}
	}
	buf.WriteByte(0)
}

func parseMDNSMessage(pkt []byte) (*mdnsMessage, error) {
	if len(pkt) < 12 || len(pkt) > mdnsMaxPacketSize {
		return nil, fmt.Errorf("invalid mDNS packet length")
	}
	id := binary.BigEndian.Uint16(pkt[0:2])
	flags := binary.BigEndian.Uint16(pkt[2:4])
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))

	if qdCount > 32 || anCount+nsCount+arCount > 64 {
		return nil, fmt.Errorf("mDNS section counts exceed limit")
	}

	msg := &mdnsMessage{
		ID:      id,
		IsQuery: flags&0x8000 == 0,
	}
	off := 12
	for i := 0; i < qdCount; i++ {
		name, next, err := readDNSName(pkt, off)
		if err != nil || next+4 > len(pkt) {
			return nil, fmt.Errorf("invalid mDNS question")
		}
		qtype := binary.BigEndian.Uint16(pkt[next : next+2])
		qclassRaw := binary.BigEndian.Uint16(pkt[next+2 : next+4])
		off = next + 4
		msg.Questions = append(msg.Questions, mdnsQuestion{
			Name:            name,
			QType:           qtype,
			QClass:          qclassRaw & 0x7FFF,
			UnicastResponse: qclassRaw&0x8000 != 0,
		})
	}

	totalRR := anCount + nsCount + arCount
	for i := 0; i < totalRR && off < len(pkt); i++ {
		name, next, err := readDNSName(pkt, off)
		if err != nil || next+10 > len(pkt) {
			break
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rclass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(pkt[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(pkt) {
			break
		}
		rdata := pkt[rdataOff : rdataOff+rdLen]
		off = rdataOff + rdLen

		rr := mdnsRR{
			Name:  name,
			Type:  rtype,
			Class: rclass & 0x7FFF,
			TTL:   ttl,
			RData: rdata,
		}
		switch rtype {
		case dnsTypePTR:
			if target, _, perr := readDNSName(pkt, rdataOff); perr == nil {
				rr.Target = target
			}
		case dnsTypeSRV:
			if rdLen >= 6 {
				rr.Port = binary.BigEndian.Uint16(rdata[4:6])
				if target, _, serr := readDNSName(pkt, rdataOff+6); serr == nil {
					rr.Target = target
				}
			}
		case dnsTypeTXT:
			pos := 0
			for pos < len(rdata) && len(rr.TXTs) < 20 {
				slen := int(rdata[pos])
				pos++
				if slen == 0 || pos+slen > len(rdata) {
					break
				}
				val := sanitizeSSDPHeaderValue(string(rdata[pos : pos+slen]))
				if val != "" {
					rr.TXTs = append(rr.TXTs, val)
				}
				pos += slen
			}
		}
		msg.Records = append(msg.Records, rr)
	}
	return msg, nil
}

func sanitizeDNSLabel(s, fallback string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteRune('-')
		}
		if b.Len() >= 48 {
			break
		}
	}
	out := strings.Trim(b.String(), "-_")
	if out == "" {
		return fallback
	}
	return out
}

func defaultMDNSServicePort(serviceName string) uint16 {
	switch serviceName {
	case mdnsCastService:
		return 8009
	case "_home-assistant._tcp.local":
		return 8123
	case "_matter._tcp.local", "_matterc._udp.local", "_matterd._udp.local":
		return 5540
	default:
		return 8009
	}
}

func defaultCastRecord(dev AccessDevice) cachedCastRecord {
	return defaultMDNSServiceRecord(dev, mdnsCastService)
}

func defaultMDNSServiceRecord(dev AccessDevice, serviceName string) cachedCastRecord {
	macHex := strings.ReplaceAll(strings.ToLower(dev.MAC), ":", "")
	suffix := macHex
	if len(suffix) > 6 {
		suffix = suffix[len(suffix)-6:]
	}
	prefix := "google-cast-"
	txts := []string{
		"id=" + macHex,
		"md=Google Cast",
		"fn=Cast-" + suffix,
		"ca=4101",
		"st=0",
	}
	if serviceName != mdnsCastService {
		prefix = sanitizeDNSLabel(strings.Split(serviceName, ".")[0], "iot") + "-"
		txts = []string{"mac=" + macHex}
	}
	slug := sanitizeDNSLabel(prefix+suffix, "iot-"+suffix)
	return cachedCastRecord{
		InstanceName: fmt.Sprintf("%s.%s", slug, serviceName),
		HostName:     fmt.Sprintf("%s.local", slug),
		Port:         defaultMDNSServicePort(serviceName),
		TXTStrings:   txts,
	}
}

func extractCachedCastRecord(dev AccessDevice, msg *mdnsMessage, now time.Time) *cachedCastRecord {
	return extractCachedServiceRecord(dev, mdnsCastService, msg, now)
}

func extractCachedServiceRecord(dev AccessDevice, serviceName string, msg *mdnsMessage, now time.Time) *cachedCastRecord {
	if msg == nil || len(msg.Records) == 0 {
		return nil
	}
	rec := defaultMDNSServiceRecord(dev, serviceName)
	found := false

	for _, rr := range msg.Records {
		if rr.Type == dnsTypePTR && rr.Name == serviceName && strings.HasSuffix(rr.Target, "."+serviceName) {
			inst := sanitizeDNSLabel(strings.TrimSuffix(rr.Target, "."+serviceName), "")
			if inst != "" {
				rec.InstanceName = inst + "." + serviceName
				found = true
			}
		}
	}
	for _, rr := range msg.Records {
		switch rr.Type {
		case dnsTypeSRV:
			if rr.Name == rec.InstanceName || strings.HasSuffix(rr.Name, "."+serviceName) {
				if rr.Port > 0 {
					rec.Port = rr.Port
				}
				if rr.Target != "" && strings.HasSuffix(rr.Target, ".local") {
					hostLbl := sanitizeDNSLabel(strings.TrimSuffix(rr.Target, ".local"), "")
					if hostLbl != "" {
						rec.HostName = hostLbl + ".local"
					}
				}
				found = true
			}
		case dnsTypeTXT:
			if (rr.Name == rec.InstanceName || strings.HasSuffix(rr.Name, "."+serviceName)) && len(rr.TXTs) > 0 {
				rec.TXTStrings = append([]string(nil), rr.TXTs...)
				found = true
			}
		}
	}
	if !found {
		return nil
	}
	rec.FetchedAt = now
	return &rec
}

func buildMDNSCastQuery(serviceName string) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT=1
	buf.Write(hdr)
	writeDNSName(&buf, serviceName)
	qtail := make([]byte, 4)
	binary.BigEndian.PutUint16(qtail[0:2], dnsTypePTR)
	binary.BigEndian.PutUint16(qtail[2:4], dnsClassIN|0x8000) // QU unicast-response bit
	buf.Write(qtail)
	return buf.Bytes()
}

func appendMDNSRRHeader(buf *bytes.Buffer, name string, rtype, rclass uint16, ttl uint32, rdata []byte) {
	writeDNSName(buf, name)
	meta := make([]byte, 10)
	binary.BigEndian.PutUint16(meta[0:2], rtype)
	binary.BigEndian.PutUint16(meta[2:4], rclass)
	binary.BigEndian.PutUint32(meta[4:8], ttl)
	binary.BigEndian.PutUint16(meta[8:10], uint16(len(rdata)))
	buf.Write(meta)
	buf.Write(rdata)
}

func encodePTRRData(target string) []byte {
	var b bytes.Buffer
	writeDNSName(&b, target)
	return b.Bytes()
}

func encodeSRVRData(port uint16, target string) []byte {
	var b bytes.Buffer
	pre := make([]byte, 6)
	binary.BigEndian.PutUint16(pre[4:6], port)
	b.Write(pre)
	writeDNSName(&b, target)
	return b.Bytes()
}

func encodeTXTRData(entries []string) []byte {
	var b bytes.Buffer
	for _, s := range entries {
		if len(s) == 0 {
			continue
		}
		if len(s) > 255 {
			s = s[:255]
		}
		b.WriteByte(byte(len(s)))
		b.WriteString(s)
	}
	if b.Len() == 0 {
		b.WriteByte(0)
	}
	return b.Bytes()
}

// buildMDNSCastResponse constructs a scoped mDNS response for an authorized Google Cast query.
func buildMDNSCastResponse(queryID uint16, q mdnsQuestion, dev AccessDevice, rec cachedCastRecord) []byte {
	return buildMDNSServiceResponse(queryID, q, dev, mdnsCastService, rec)
}

// buildMDNSServiceResponse constructs a scoped mDNS response for a registered device's service,
// rewriting the A record strictly to ReservedIP and AAAA to ReservedIPv6 (if configured).
func buildMDNSServiceResponse(queryID uint16, q mdnsQuestion, dev AccessDevice, serviceName string, rec cachedCastRecord) []byte {
	v4 := net.ParseIP(dev.ReservedIP).To4()
	var v6 net.IP
	if dev.ReservedIPv6 != "" {
		if parsed := net.ParseIP(dev.ReservedIPv6); parsed != nil && parsed.To4() == nil {
			v6 = parsed.To16()
		}
	}
	if v4 == nil && v6 == nil {
		return nil
	}
	if rec.InstanceName == "" {
		rec = defaultMDNSServiceRecord(dev, serviceName)
	}
	if rec.Port == 0 {
		rec.Port = defaultMDNSServicePort(serviceName)
	}

	var anCount uint16
	var records bytes.Buffer
	addPTR := func(name, target string) {
		appendMDNSRRHeader(&records, name, dnsTypePTR, dnsClassIN, 120, encodePTRRData(target))
		anCount++
	}
	addAddrs := func() {
		if v4 != nil {
			appendMDNSRRHeader(&records, rec.HostName, dnsTypeA, dnsClassIN|0x8000, 120, v4)
			anCount++
		}
		if v6 != nil {
			appendMDNSRRHeader(&records, rec.HostName, dnsTypeAAAA, dnsClassIN|0x8000, 120, v6)
			anCount++
		}
	}
	addBundle := func() {
		appendMDNSRRHeader(&records, rec.InstanceName, dnsTypeSRV, dnsClassIN|0x8000, 120, encodeSRVRData(rec.Port, rec.HostName))
		anCount++
		appendMDNSRRHeader(&records, rec.InstanceName, dnsTypeTXT, dnsClassIN|0x8000, 120, encodeTXTRData(rec.TXTStrings))
		anCount++
		addAddrs()
	}

	switch {
	case q.Name == mdnsMetaService && (q.QType == dnsTypePTR || q.QType == dnsTypeANY):
		addPTR(mdnsMetaService, serviceName)
		addPTR(serviceName, rec.InstanceName)
		addBundle()
	case q.Name == serviceName && (q.QType == dnsTypePTR || q.QType == dnsTypeANY):
		addPTR(serviceName, rec.InstanceName)
		addBundle()
	case q.Name == rec.InstanceName:
		if q.QType == dnsTypeSRV || q.QType == dnsTypeTXT || q.QType == dnsTypeANY {
			addBundle()
		}
	case q.Name == rec.HostName:
		if v4 != nil && (q.QType == dnsTypeA || q.QType == dnsTypeANY) {
			appendMDNSRRHeader(&records, rec.HostName, dnsTypeA, dnsClassIN|0x8000, 120, v4)
			anCount++
		}
		if v6 != nil && (q.QType == dnsTypeAAAA || q.QType == dnsTypeANY) {
			appendMDNSRRHeader(&records, rec.HostName, dnsTypeAAAA, dnsClassIN|0x8000, 120, v6)
			anCount++
		}
	}

	if anCount == 0 {
		return nil
	}
	var pkt bytes.Buffer
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], queryID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8400) // QR=1, AA=1
	binary.BigEndian.PutUint16(hdr[6:8], anCount)
	pkt.Write(hdr)
	pkt.Write(records.Bytes())
	return pkt.Bytes()
}
