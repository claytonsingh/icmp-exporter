package main

import (
	"github.com/claytonsingh/icmp-exporter/netprobe"
	"github.com/prometheus/client_golang/prometheus"
)

type metaMetric struct {
	desc *prometheus.Desc
	kind prometheus.ValueType
}

func (this *metaMetric) MakeInt(value int64, labelValues ...string) prometheus.Metric {
	if this.kind == prometheus.CounterValue {
		// Mask to the largest number a float64 can store without whole number rounding errors.
		return prometheus.MustNewConstMetric(this.desc, this.kind, float64(value&0x000fffffffffffff), labelValues...)
	} else {
		return prometheus.MustNewConstMetric(this.desc, this.kind, float64(value), labelValues...)
	}
}

type metaCollector struct {
	pinger                   *netprobe.Native
	icmp_exporter_build_info metaMetric

	icmp_packets_sent_total           metaMetric
	icmp_packets_recv_total           metaMetric
	icmp_packets_error_total          metaMetric
	icmp_active_probes                metaMetric
	icmp_socket_receive_memory_bytes  metaMetric
	icmp_socket_receive_buffer_bytes  metaMetric
	icmp_socket_dropped_packets_total metaMetric

	tcp_packets_sent_total           metaMetric
	tcp_packets_recv_total           metaMetric
	tcp_packets_error_total          metaMetric
	tcp_active_probes                metaMetric
	tcp_socket_receive_memory_bytes  metaMetric
	tcp_socket_receive_buffer_bytes  metaMetric
	tcp_socket_dropped_packets_total metaMetric
}

// RegisterPingerMetrics registers the collector for pinger and socket metrics.
func RegisterPingerMetrics(p *netprobe.Native) {
	prometheus.MustRegister(newMetaCollector(p))
}

func newMetaCollector(p *netprobe.Native) *metaCollector {
	metric := func(name string, kind prometheus.ValueType, help string, labels ...string) metaMetric {
		return metaMetric{desc: prometheus.NewDesc(name, help, labels, nil), kind: kind}
	}
	return &metaCollector{
		pinger:                   p,
		icmp_exporter_build_info: metaMetric{desc: prometheus.NewDesc("icmp_exporter_build_info", "Build information for the deployed ICMP exporter", nil, prometheus.Labels{"version": versionString}), kind: prometheus.GaugeValue},

		icmp_packets_sent_total:           metric("icmp_packets_sent_total", prometheus.CounterValue, "The total number of transmitted ICMP packets"),
		icmp_packets_recv_total:           metric("icmp_packets_recv_total", prometheus.CounterValue, "The total number of received ICMP packets"),
		icmp_packets_error_total:          metric("icmp_packets_error_total", prometheus.CounterValue, "The total number of ICMP error packets"),
		icmp_active_probes:                metric("icmp_active_probes", prometheus.GaugeValue, "The number of active ICMP probes"),
		icmp_socket_receive_memory_bytes:  metric("icmp_socket_receive_memory_bytes", prometheus.GaugeValue, "Kernel memory charged to the ICMP probe socket receive buffer, including queued transmit timestamps.", "family"),
		icmp_socket_receive_buffer_bytes:  metric("icmp_socket_receive_buffer_bytes", prometheus.GaugeValue, "Effective kernel receive buffer limit for the ICMP probe socket.", "family"),
		icmp_socket_dropped_packets_total: metric("icmp_socket_dropped_packets_total", prometheus.CounterValue, "Packets dropped on the receive side of the ICMP probe socket as reported by the kernel.", "family"),

		tcp_packets_sent_total:           metric("tcp_packets_sent_total", prometheus.CounterValue, "The total number of TCP packets sent"),
		tcp_packets_recv_total:           metric("tcp_packets_recv_total", prometheus.CounterValue, "The total number of TCP packets received"),
		tcp_packets_error_total:          metric("tcp_packets_error_total", prometheus.CounterValue, "The total number of TCP error packets"),
		tcp_active_probes:                metric("tcp_active_probes", prometheus.GaugeValue, "The number of active TCP probes"),
		tcp_socket_receive_memory_bytes:  metric("tcp_socket_receive_memory_bytes", prometheus.GaugeValue, "Kernel memory charged to the TCP probe socket receive buffer, including queued transmit timestamps.", "family"),
		tcp_socket_receive_buffer_bytes:  metric("tcp_socket_receive_buffer_bytes", prometheus.GaugeValue, "Effective kernel receive buffer limit for the TCP probe socket.", "family"),
		tcp_socket_dropped_packets_total: metric("tcp_socket_dropped_packets_total", prometheus.CounterValue, "Packets dropped on the receive side of the TCP probe socket as reported by the kernel.", "family"),
	}
}

func (this *metaCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- this.icmp_exporter_build_info.desc

	ch <- this.icmp_packets_sent_total.desc
	ch <- this.icmp_packets_recv_total.desc
	ch <- this.icmp_packets_error_total.desc
	ch <- this.icmp_active_probes.desc
	ch <- this.icmp_socket_receive_memory_bytes.desc
	ch <- this.icmp_socket_receive_buffer_bytes.desc
	ch <- this.icmp_socket_dropped_packets_total.desc

	ch <- this.tcp_packets_sent_total.desc
	ch <- this.tcp_packets_recv_total.desc
	ch <- this.tcp_packets_error_total.desc
	ch <- this.tcp_active_probes.desc
	ch <- this.tcp_socket_receive_memory_bytes.desc
	ch <- this.tcp_socket_receive_buffer_bytes.desc
	ch <- this.tcp_socket_dropped_packets_total.desc
}

func (this *metaCollector) Collect(ch chan<- prometheus.Metric) {
	ch <- this.icmp_exporter_build_info.MakeInt(1)

	ch <- this.icmp_packets_sent_total.MakeInt(this.pinger.ICMPNative.GetSentCount())
	ch <- this.icmp_packets_recv_total.MakeInt(this.pinger.ICMPNative.GetReceivedCount())
	ch <- this.icmp_packets_error_total.MakeInt(this.pinger.ICMPNative.GetErrorCount())
	ch <- this.icmp_active_probes.MakeInt(this.pinger.GetICMPActiveProbes())

	ch <- this.tcp_packets_sent_total.MakeInt(this.pinger.TCPNative.GetSentCount())
	ch <- this.tcp_packets_recv_total.MakeInt(this.pinger.TCPNative.GetReceivedCount())
	ch <- this.tcp_packets_error_total.MakeInt(this.pinger.TCPNative.GetErrorCount())
	ch <- this.tcp_active_probes.MakeInt(this.pinger.GetTCPActiveProbes())

	active := make([]probeSocket, 0, 4)
	appendSocket := func(inode uint64, protocol, family string) {
		if inode != 0 {
			active = append(active, probeSocket{inode: inode, protocol: protocol, family: family})
		}
	}
	appendSocket(this.pinger.ICMPNative.ProbeSocketInode4(), "icmp", "ipv4")
	appendSocket(this.pinger.ICMPNative.ProbeSocketInode6(), "icmp", "ipv6")
	appendSocket(this.pinger.TCPNative.ProbeSocketInode4(), "tcp", "ipv4")
	appendSocket(this.pinger.TCPNative.ProbeSocketInode6(), "tcp", "ipv6")

	memory, err := dumpSocketMemory(active)
	if err == nil {
		for _, socket := range active {
			values := memory[uint32(socket.inode)]
			switch socket.protocol {
			case "icmp":
				ch <- this.icmp_socket_receive_memory_bytes.MakeInt(int64(values.receiveMemoryBytes), socket.family)
				ch <- this.icmp_socket_receive_buffer_bytes.MakeInt(int64(values.receiveBufferBytes), socket.family)
				ch <- this.icmp_socket_dropped_packets_total.MakeInt(int64(values.droppedPackets), socket.family)
			case "tcp":
				ch <- this.tcp_socket_receive_memory_bytes.MakeInt(int64(values.receiveMemoryBytes), socket.family)
				ch <- this.tcp_socket_receive_buffer_bytes.MakeInt(int64(values.receiveBufferBytes), socket.family)
				ch <- this.tcp_socket_dropped_packets_total.MakeInt(int64(values.droppedPackets), socket.family)
			}
		}
	}
}
