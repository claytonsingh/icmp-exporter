package main

import (
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// Linux UAPI layouts from inet_diag.h. Family and protocol occupy the first
// two request bytes, and the inode is the last word of inet_diag_msg.
const (
	inetDiagRequestSize = 56
	inetDiagMessageSize = 72
	inetDiagSMemInfo    = 7
	socketDiagSequence  = 1 // Each dump uses a new netlink socket.
	socketDiagTimeout   = 250 * time.Millisecond
)

type probeSocket struct {
	inode    uint64
	protocol string
	family   string
}

type socketMemory struct {
	receiveMemoryBytes uint32
	receiveBufferBytes uint32
	droppedPackets     uint32
}

// dumpSocketMemory returns readings only if every requested family dump succeeds.
func dumpSocketMemory(sockets []probeSocket) (map[uint32]socketMemory, error) {
	dumpFamily := func(family int, sockets []probeSocket) (map[uint32]socketMemory, error) {
		deadline := time.Now().Add(socketDiagTimeout)
		fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_SOCK_DIAG)
		if err != nil {
			return nil, err
		}
		defer unix.Close(fd)

		var request [unix.NLMSG_HDRLEN + inetDiagRequestSize]byte
		header := unix.NlMsghdr{
			Len:   uint32(len(request)),
			Type:  unix.SOCK_DIAG_BY_FAMILY,
			Flags: unix.NLM_F_REQUEST | unix.NLM_F_DUMP,
			Seq:   socketDiagSequence,
		}
		if _, err := binary.Encode(request[:unix.NLMSG_HDRLEN], binary.NativeEndian, header); err != nil {
			return nil, fmt.Errorf("encode socket diagnostic request header: %w", err)
		}
		body := request[unix.NLMSG_HDRLEN:]
		body[0] = byte(family)
		body[1] = unix.IPPROTO_RAW
		body[2] = 1 << (inetDiagSMemInfo - 1)
		binary.NativeEndian.PutUint32(body[4:8], ^uint32(0)) // Include every socket state.
		if err := unix.Sendto(fd, request[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return nil, err
		}

		memory := make(map[uint32]socketMemory, len(sockets))
		for _, socket := range sockets {
			memory[uint32(socket.inode)] = socketMemory{}
		}
		buffer := make([]byte, 64*1024)
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, unix.ETIMEDOUT
			}
			ready, err := unix.Poll(poll, int((remaining+time.Millisecond-1)/time.Millisecond))
			if err == unix.EINTR || (err == nil && ready == 0) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if time.Until(deadline) <= 0 {
				return nil, unix.ETIMEDOUT
			}
			n, _, flags, from, err := unix.Recvmsg(fd, buffer, nil, 0)
			if err == unix.EINTR || err == unix.EAGAIN {
				continue
			}
			if err != nil {
				return nil, err
			}
			sender, ok := from.(*unix.SockaddrNetlink)
			if !ok || sender.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
				return nil, fmt.Errorf("invalid socket diagnostic datagram")
			}
			done, err := parseSocketDiag(buffer[:n], family, memory)
			if err != nil {
				return nil, err
			}
			if done {
				return memory, nil
			}
		}
	}

	families := make(map[string][]probeSocket)
	for _, socket := range sockets {
		families[socket.family] = append(families[socket.family], socket)
	}
	result := make(map[uint32]socketMemory, len(sockets))
	for _, family := range slices.Sorted(maps.Keys(families)) {
		var addressFamily int
		switch family {
		case "ipv4":
			addressFamily = unix.AF_INET
		case "ipv6":
			addressFamily = unix.AF_INET6
		default:
			return nil, fmt.Errorf("unsupported socket diagnostic family %q: %w", family, unix.EINVAL)
		}
		memory, err := dumpFamily(addressFamily, families[family])
		if err != nil {
			return nil, fmt.Errorf("socket diagnostic dump for %s: %w", family, err)
		}
		maps.Copy(result, memory)
	}
	return result, nil
}

func parseSocketDiag(packet []byte, family int, memory map[uint32]socketMemory) (bool, error) {
	for len(packet) != 0 {
		var header unix.NlMsghdr
		if _, err := binary.Decode(packet, binary.NativeEndian, &header); err != nil {
			return false, fmt.Errorf("short socket diagnostic message header")
		}
		if header.Len < unix.NLMSG_HDRLEN || uint64(header.Len) > uint64(len(packet)) {
			return false, fmt.Errorf("invalid socket diagnostic message length")
		}
		aligned := (uint64(header.Len) + 3) &^ 3
		if aligned > uint64(len(packet)) {
			return false, fmt.Errorf("missing socket diagnostic message padding")
		}
		if header.Seq != socketDiagSequence || header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return false, fmt.Errorf("invalid or interrupted socket diagnostic dump")
		}
		body := packet[unix.NLMSG_HDRLEN:header.Len]
		packet = packet[aligned:]
		switch header.Type {
		case unix.NLMSG_NOOP:
			continue
		case unix.NLMSG_DONE, unix.NLMSG_ERROR:
			if len(body) < 4 {
				return false, fmt.Errorf("short socket diagnostic status")
			}
			status := int32(binary.NativeEndian.Uint32(body[:4]))
			if status < 0 {
				return false, unix.Errno(-int64(status))
			}
			if status != 0 || (header.Type == unix.NLMSG_DONE && len(packet) != 0) {
				return false, fmt.Errorf("invalid socket diagnostic status")
			}
			if header.Type == unix.NLMSG_DONE {
				return true, nil
			}
		case unix.SOCK_DIAG_BY_FAMILY:
			if len(body) < inetDiagMessageSize || int(body[0]) != family {
				return false, fmt.Errorf("invalid socket diagnostic record")
			}
			inode := binary.NativeEndian.Uint32(body[inetDiagMessageSize-4 : inetDiagMessageSize])
			if _, owned := memory[inode]; owned {
				values, err := parseSocketMemory(body[inetDiagMessageSize:])
				if err != nil {
					return false, err
				}
				memory[inode] = values
			}
		default:
			return false, fmt.Errorf("unexpected socket diagnostic message type %d", header.Type)
		}
	}
	return false, nil
}

func parseSocketMemory(attributes []byte) (socketMemory, error) {
	var values socketMemory
	for len(attributes) != 0 {
		var header unix.NlAttr
		if _, err := binary.Decode(attributes, binary.NativeEndian, &header); err != nil {
			return socketMemory{}, fmt.Errorf("short socket diagnostic attribute header")
		}
		length := int(header.Len)
		aligned := (length + 3) &^ 3
		if length < unix.NLA_HDRLEN || aligned > len(attributes) {
			return socketMemory{}, fmt.Errorf("invalid socket diagnostic attribute length")
		}
		if header.Type == inetDiagSMemInfo {
			payload := attributes[unix.NLA_HDRLEN:length]
			if len(payload)%4 != 0 {
				return socketMemory{}, fmt.Errorf("invalid socket memory attribute length")
			}
			read := func(field int) uint32 {
				if field >= len(payload)/4 {
					return 0
				}
				return binary.NativeEndian.Uint32(payload[field*4:])
			}
			values = socketMemory{
				receiveMemoryBytes: read(unix.SK_MEMINFO_RMEM_ALLOC),
				receiveBufferBytes: read(unix.SK_MEMINFO_RCVBUF),
				droppedPackets:     read(unix.SK_MEMINFO_DROPS),
			}
		}
		attributes = attributes[aligned:]
	}
	return values, nil
}
