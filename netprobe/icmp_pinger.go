package netprobe

import (
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/net/bpf"
	syscall "golang.org/x/sys/unix"
)

const (
	// IPv4 and TCP headers allow at most 40 one-byte options.
	maxPacketOptions = 40
	payload          = "\000\000\000\000\000\000\000\000....github.com/claytonsingh/icmp-exporter......."
	//                                          ........................................................
)

type nativePinger struct {
	timestampStart time.Time
	timestampSend  int64
	timestampRecv  int64
	packet         IcmpPacket
	probe          *PingProbe
	mutex          sync.Mutex
}

type ICMPNative struct {
	socket4        int
	socket6        int
	nativePinger   *SafeOrderedMap[uint64, *nativePinger]
	started        atomic.Int64
	timeout        time.Duration
	receiveBuffer  int
	identifier     uint16
	timestampType  int
	timestampFlags int
	interface4     string
	interface6     string
	srcIP4         net.IP
	srcIP6         net.IP
	transmitBuffer gopacket.SerializeBuffer
	SequenceNumber uint16
	random         *rand.Rand
	sentCount      atomic.Int64
	recvCount      atomic.Int64
	errorCount     atomic.Int64
}

func NewICMPNative(hardware bool, iface4 string, iface6 string, timeout int, identifier uint16, receiveBuffer int) *ICMPNative {
	var this ICMPNative
	this.nativePinger = NewSafeOrderedMap[uint64, *nativePinger]()
	this.timeout = time.Duration(timeout) * time.Millisecond
	this.receiveBuffer = receiveBuffer
	this.interface4 = iface4
	this.interface6 = iface6
	this.transmitBuffer = gopacket.NewSerializeBuffer()
	this.random = rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))

	this.identifier = identifier
	if this.identifier == 0 { // Default identifier is pid
		this.identifier = (uint16)(os.Getpid())
	}
	if this.identifier == 1 { // If this is launched in a docker container then we are pid 1 so pick a random identifier
		this.identifier = (uint16)(this.random.IntN(65535))
	}

	if hardware {
		this.timestampFlags = syscall.SOF_TIMESTAMPING_RX_HARDWARE | syscall.SOF_TIMESTAMPING_TX_HARDWARE | syscall.SOF_TIMESTAMPING_RAW_HARDWARE
		this.timestampType = 2
	} else {
		this.timestampFlags = syscall.SOF_TIMESTAMPING_RX_SOFTWARE | syscall.SOF_TIMESTAMPING_TX_SOFTWARE | syscall.SOF_TIMESTAMPING_SOFTWARE
		this.timestampType = 0
	}

	return &this
}

func (this *ICMPNative) Start() {
	if !this.started.CompareAndSwap(0, 1) {
		return
	}

	/// ICMP
	if this.interface4 != "" {
		if socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP); err != nil {
			panic(err)
		} else {
			this.socket4 = socket
		}

		if err := socket_set_recv_buffer(this.socket4, this.receiveBuffer, "ICMP IPv4"); err != nil {
			panic(err)
		}
		if err := socketSetInterface(this.socket4, this.interface4, this.timestampFlags); err != nil {
			panic(err)
		}
		if err := socket_set_flags(this.socket4, 4, this.timestampFlags, 0, 0); err != nil {
			panic(err)
		}

		if err := (BpfFilter{
			// Check for ipv4
			bpf.LoadAbsolute{Off: 9, Size: 1},
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 1, SkipTrue: 8},
			// Check ipv4 flags. Ignore if any are set
			bpf.LoadAbsolute{Off: 6, Size: 2},
			bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1FFF, SkipTrue: 6},
			// Save ipv4 header length into X
			bpf.LoadMemShift{Off: 0},
			// Load icmp "Type" and "Code" fields. Ignore if the type/code is not icmp echo response
			bpf.LoadIndirect{Off: 0, Size: 2},
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0, SkipTrue: 3, SkipFalse: 0},
			// Load icmp "identifier" field. Ignore if the identifier is not ours
			bpf.LoadIndirect{Off: 4, Size: 2},
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(this.identifier), SkipTrue: 1},
			// Verdict is "send up to 4k of the packet to userspace."
			bpf.RetConstant{Val: 4096},
			// Verdict is "ignore packet."
			bpf.RetConstant{Val: 0},
		}.ApplyTo(this.socket4)); err != nil {
			panic(err)
		}

		this.srcIP4, _ = getInterfaceIP(this.interface4, true)
	}

	if this.interface6 != "" {
		if socket, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_ICMPV6); err != nil {
			panic(err)
		} else {
			this.socket6 = socket
		}
		if err := socket_set_recv_buffer(this.socket6, this.receiveBuffer, "ICMP IPv6"); err != nil {
			panic(err)
		}

		if err := socketSetInterface(this.socket6, this.interface6, this.timestampFlags); err != nil {
			panic(err)
		}
		if err := socket_set_flags(this.socket6, 6, this.timestampFlags, 0, 0); err != nil {
			panic(err)
		}

		// ipv6 is shit, so we only get the payload and not a whole packet. There is no way to generate a filter so hand roll it.
		if err := (BpfFilter{
			// Load "Type" and "Code" fields. Exit 0 if the type/code is not icmp echo response
			bpf.LoadAbsolute{Off: 0, Size: 2},
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x8100, SkipTrue: 3},
			// Load "identifier" field. Exit 0 if the identifier is not ours
			bpf.LoadAbsolute{Off: 4, Size: 2},
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(this.identifier), SkipTrue: 1},
			// Verdict is "send up to 4k of the packet to userspace."
			bpf.RetConstant{Val: 4096},
			// Verdict is "ignore packet."
			bpf.RetConstant{Val: 0},
		}.ApplyTo(this.socket6)); err != nil {
			panic(err)
		}

		this.srcIP6, _ = getInterfaceIP(this.interface6, false)
	}

	if this.socket4 > 0 {
		go this.receiveIcmp4()
		go this.errorIcmp4()
	}
	if this.socket6 > 0 {
		go this.receiveIcmp6()
		go this.errorIcmp6()
	}

	go this.timeoutThread()

	this.started.Store(2)
}

func (this *ICMPNative) timeoutThread() {
	for {
		if key, pinger, ok := this.nativePinger.Front(); !ok {
			time.Sleep(this.timeout)
		} else {
			dt := pinger.timestampStart.Sub(time.Now()) + this.timeout

			if dt > 0 {
				time.Sleep(dt)
			}

			this.nativePinger.Delete(key)

			pinger.mutex.Lock()

			// Classify the probe at timeout:
			//   - Failure: RX == 0 means no receive timestamp was recorded. This can happen
			//     if ARP resolution fails before transmission or a sent probe gets no reply.
			//     RX < 0 with TX <= 0 also counts as loss because neither timestamp is usable.
			//   - Success: TX > 0 and RX >= TX means the reply has a measurable RTT.
			//     Equal timestamps give a zero RTT at the exporter's microsecond resolution.
			//   - Error: A reply has a positive RX but no usable TX timestamp, a positive TX
			//     is paired with a negative RX, or both timestamps are positive and RX precedes
			//     TX. Count a timing error and skip the probe sample.
			if pinger.timestampRecv == 0 || (pinger.timestampRecv < 0 && pinger.timestampSend <= 0) {
				this.sentCount.Add(1)
				pinger.probe.AddSample(PingResult{
					Success:      false,
					RountripTime: 0,
					Timestamp:    pinger.timestampStart,
				})
			} else if pinger.timestampSend > 0 && pinger.timestampSend <= pinger.timestampRecv {
				this.sentCount.Add(1)
				pinger.probe.AddSample(PingResult{
					Success:      true,
					RountripTime: pinger.timestampRecv - pinger.timestampSend,
					Timestamp:    pinger.timestampStart,
				})
				this.recvCount.Add(1)
			} else {
				this.errorCount.Add(1)
			}
			pinger.mutex.Unlock()
		}
	}
}

func (this *ICMPNative) IncrementSequenceNumber() {
	this.SequenceNumber += 1

	// If the interface changes, we need to update the source IP
	if this.socket4 > 0 && this.interface4 != "" {
		this.srcIP4, _ = getInterfaceIP(this.interface4, true)
	}
	if this.socket6 > 0 && this.interface6 != "" {
		this.srcIP6, _ = getInterfaceIP(this.interface6, false)
	}
}

func (this *ICMPNative) Transmit(probe *PingProbe) {

	// Find a random identifier that is not in use
	var id uint64
	for {
		id = this.random.Uint64()
		if _, ok := this.nativePinger.Get(id); !ok {
			break
		}
	}

	var pinger nativePinger
	pinger.timestampStart = time.Now()
	pinger.probe = probe

	if IsIPv4(pinger.probe.IPAddress) {
		if this.socket4 > 0 {
			this.nativePinger.Set(id, &pinger)
			pinger.packet = IcmpPacket{
				Type:           8,
				Code:           0,
				Identifier:     this.identifier,
				SequenceNumber: this.SequenceNumber,
				Payload:        make([]byte, len(payload)),
			}
			copy(pinger.packet.Payload, payload)
			WriteUint64(pinger.packet.Payload, 0, id)

			err := IcmpSerialize(this.transmitBuffer, this.srcIP4, pinger.probe.IPAddress, this.identifier, this.SequenceNumber, pinger.packet.Payload)
			if err != nil {
				panic(err)
			}
			address := syscall.SockaddrInet4{Addr: Ipv4ToBytes(pinger.probe.IPAddress)}
			pinger.mutex.Lock()
			if err := syscall.Sendto(this.socket4, this.transmitBuffer.Bytes(), 0, &address); err != nil {
				switch err {
				case syscall.ENETUNREACH: // network is unreachable
					// pinger.timestampSend = 0
				case syscall.EHOSTUNREACH: // host is unreachable
					// pinger.timestampSend = 0
				case syscall.EACCES: // things like arp failed at L2 ( permission denied )
					pinger.timestampSend = -1
				default:
					panic(err)
				}
			}
			pinger.mutex.Unlock()
		}
	} else {
		if this.socket6 > 0 {
			this.nativePinger.Set(id, &pinger)
			pinger.packet = IcmpPacket{
				Type:           128,
				Code:           0,
				Identifier:     this.identifier,
				SequenceNumber: this.SequenceNumber,
				Payload:        make([]byte, len(payload)),
			}
			copy(pinger.packet.Payload, payload)
			WriteUint64(pinger.packet.Payload, 0, id)

			err := IcmpSerialize(this.transmitBuffer, this.srcIP6, pinger.probe.IPAddress, this.identifier, this.SequenceNumber, pinger.packet.Payload)
			if err != nil {
				panic(err)
			}
			address := syscall.SockaddrInet6{Addr: Ipv6ToBytes(pinger.probe.IPAddress)}
			pinger.mutex.Lock()
			if err := syscall.Sendto(this.socket6, this.transmitBuffer.Bytes(), 0, &address); err != nil {
				switch err {
				case syscall.ENETUNREACH: // network is unreachable
					// pinger.timestampSend = 0
				case syscall.EHOSTUNREACH: // host is unreachable
					// pinger.timestampSend = 0
				case syscall.EACCES: // things like arp failed at L2 ( permission denied )
					pinger.timestampSend = -1
				default:
					panic(err)
				}
			}
			pinger.mutex.Unlock()
		}
	}
}

func (this *ICMPNative) receiveIcmp4() {
	ip4 := layers.IPv4{Options: make([]layers.IPv4Option, 0, maxPacketOptions)}
	var ic4 layers.ICMPv4
	parser4 := gopacket.NewDecodingLayerParser(layers.LayerTypeIPv4, &ip4, &ic4)
	parser4.IgnoreUnsupported = true

	data := make([]byte, syscall.Getpagesize())
	decoded := make([]gopacket.LayerType, 0, 4)
	for {
		ip, ndata, ts := readSocket(this.socket4, data, this.timestampType)
		if ip.Is4In6() {
			decoded = decoded[:0]
			if err := parser4.DecodeLayers(data[:ndata], &decoded); err == nil {
				for _, layer := range decoded {
					if layer == layers.LayerTypeICMPv4 {
						if len(ic4.Payload) >= 8 {
							id := ReadUInt64(ic4.Payload, 0)

							np, ok := this.nativePinger.Get(id)

							if ok && np.probe.IPAddress.Equal(ip4.SrcIP) && ic4.TypeCode == 0 && ic4.Seq == np.packet.SequenceNumber {
								np.mutex.Lock()
								if np.timestampRecv == 0 {
									np.timestampRecv = ts
								}
								np.mutex.Unlock()
							}
						}
					}
				}
			} else {
				fmt.Println("rx err ", err)
			}
		}
	}
}

func (this *ICMPNative) receiveIcmp6() {
	var ic6 layers.ICMPv6
	parser6 := gopacket.NewDecodingLayerParser(layers.LayerTypeICMPv6, &ic6)
	parser6.IgnoreUnsupported = true

	data := make([]byte, syscall.Getpagesize())
	decoded := make([]gopacket.LayerType, 0, 4)
	for {
		ip, ndata, ts := readSocket(this.socket6, data, this.timestampType)
		if ip.Is6() && !ip.Is4In6() {
			decoded = decoded[:0]
			if err := parser6.DecodeLayers(data[:ndata], &decoded); err == nil {
				for _, layer := range decoded {
					if layer == layers.LayerTypeICMPv6 {
						if len(ic6.Payload) >= 12 {
							id := ReadUInt64(ic6.Payload, 4)
							Seq := ReadUInt16(ic6.Payload, 2)

							np, ok := this.nativePinger.Get(id)

							if ok && np.probe.IPAddress.Equal(ip.AsSlice()) && ic6.TypeCode&0xFF00 == 0x8100 && Seq == np.packet.SequenceNumber {
								np.mutex.Lock()
								if np.timestampRecv == 0 {
									np.timestampRecv = ts
								}
								np.mutex.Unlock()
							}
						}
					}
				}
			} else {
				fmt.Println("rx err ", err)
			}
		}
	}
}

func (this *ICMPNative) errorIcmp4() {
	var eth layers.Ethernet
	ip4 := layers.IPv4{Options: make([]layers.IPv4Option, 0, maxPacketOptions)}
	var ic4 layers.ICMPv4

	parser := gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &ip4, &ic4)
	parser.IgnoreUnsupported = true

	data := make([]byte, syscall.Getpagesize())
	decoded := make([]gopacket.LayerType, 0, 4)
	for {
		_, ndata, ts := readSocketErr(this.socket4, data, this.timestampType)
		decoded = decoded[:0]
		if err := parser.DecodeLayers(data[:ndata], &decoded); err == nil {
			for _, layer := range decoded {
				if layer == layers.LayerTypeICMPv4 {
					id := ReadUInt64(ic4.Payload, 0)

					np, ok := this.nativePinger.Get(id)

					if ok && ip4.DstIP.Equal(np.probe.IPAddress) && ic4.TypeCode == (8<<8) && ic4.Seq == np.packet.SequenceNumber {
						np.mutex.Lock()
						if np.timestampSend == 0 {
							np.timestampSend = ts
						}
						np.mutex.Unlock()
					}
					break
				}
			}
		} else {
			fmt.Println("er err ", err)
		}
	}
}

func (this *ICMPNative) errorIcmp6() {
	var eth layers.Ethernet
	var ip6 layers.IPv6
	var ic6 layers.ICMPv6

	parser := gopacket.NewDecodingLayerParser(layers.LayerTypeEthernet, &eth, &ip6, &ic6)
	parser.IgnoreUnsupported = true

	data := make([]byte, syscall.Getpagesize())
	decoded := make([]gopacket.LayerType, 0, 4)
	for {
		_, ndata, ts := readSocketErr(this.socket6, data, this.timestampType)
		decoded = decoded[:0]
		if err := parser.DecodeLayers(data[:ndata], &decoded); err == nil {
			if slices.Contains(decoded, layers.LayerTypeICMPv6) {
				id := ReadUInt64(ip6.Payload, 8)
				Seq := ReadUInt16(ip6.Payload, 6)

				np, ok := this.nativePinger.Get(id)

				if ok && ip6.DstIP.Equal(np.probe.IPAddress) && ic6.TypeCode&0xFF00 == 0x8000 && Seq == np.packet.SequenceNumber {
					np.mutex.Lock()
					if np.timestampSend == 0 {
						np.timestampSend = ts
					}
					np.mutex.Unlock()
				}
			}
		} else {
			fmt.Println("er err ", err)
		}
	}
}

// GetSentCount returns the total number of ICMP packets sent
func (this *ICMPNative) GetSentCount() int64 {
	return this.sentCount.Load()
}

// GetReceivedCount returns the total number of ICMP packets received
func (this *ICMPNative) GetReceivedCount() int64 {
	return this.recvCount.Load()
}

// GetErrorCount returns the total number of ICMP socket errors
func (this *ICMPNative) GetErrorCount() int64 {
	return this.errorCount.Load()
}

// ProbeSocketInode4 returns the inode of the ICMP socket for IPv4.
func (this *ICMPNative) ProbeSocketInode4() uint64 {
	if this.started.Load() == 2 {
		var stat syscall.Stat_t
		if this.socket4 > 0 {
			if err := syscall.Fstat(this.socket4, &stat); err == nil {
				return uint64(stat.Ino)
			}
		}
	}
	return 0
}

// ProbeSocketInode6 returns the inode of the ICMP socket for IPv6.
func (this *ICMPNative) ProbeSocketInode6() uint64 {
	if this.started.Load() == 2 {
		var stat syscall.Stat_t
		if this.socket6 > 0 {
			if err := syscall.Fstat(this.socket6, &stat); err == nil {
				return uint64(stat.Ino)
			}
		}
	}
	return 0
}
