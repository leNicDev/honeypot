package shell

import (
	"fmt"
	"strings"
	"time"

	"honeypot/internal/vfs"
)

// putMoreKernelFiles adds the files in /proc that few programs read.
func (h *Host) putMoreKernelFiles() {
	fs := h.image
	put := func(name string, perm uint16, text string) {
		fs.PutGenerated("/proc/"+name, vfs.Info{Perm: perm}, func() []byte { return []byte(text) })
	}
	const (
		v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
		v6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
	)
	for name, text := range map[string]string{
		"anycast6": "", "dev_mcast": "2    eth0            1     0     333300000001\n2    eth0            1     0     01005e000001\n",
		"icmp": v4 + "             \n", "icmp6": v6 + "\n", "raw6": v6 + "\n", "udplite": " " + v4 + "            \n", "udplite6": v6 + "\n",
		"igmp6":         "1    lo              ff020000000000000000000000000001     1 0000000C 0\n1    lo              ff010000000000000000000000000001     1 00000008 0\n2    eth0            ff020000000000000000000000000001     1 0000000C 0\n2    eth0            ff010000000000000000000000000001     1 00000008 0\n",
		"ip6_flowlabel": "Label S Owner  Users  Linger Expires  Dst                              Opt\n",
		"ip6_mr_cache":  "Group                            Origin                           Iif      Pkts  Bytes     Wrong  Oifs\n", "ip6_mr_vif": "Interface      BytesIn  PktsIn  BytesOut PktsOut Flags\n",
		"ip_mr_cache": "Group    Origin   Iif     Pkts    Bytes    Wrong Oifs\n", "ip_mr_vif": "Interface      BytesIn  PktsIn  BytesOut PktsOut Flags Local    Remote\n",
		"mcfilter": "Idx Device        MCA        SRC    INC    EXC\n", "mcfilter6": "Idx Device                Multicast Address                   Source Address    INC    EXC\n",
		"psched": "000003e8 00000040 000f4240 3b9aca00\n", "ptype": "Type Device      Function\n0800          ip_rcv\n0806          arp_rcv\n86dd          ipv6_rcv\n",
		"rt6_stats": "0001 0001 0002 0001 0000 0000 0000\n", "rt_acct": strings.Repeat("\x00", 4096),
		"wireless": "Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE\n face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22\n",
	} {
		put("net/"+name, 0o444, text)
	}
	numbers := func(names string, width int) string {
		var b strings.Builder
		for name := range strings.FieldsSeq(names) {
			fmt.Fprintf(&b, "%-*s\t0\n", width, name)
		}
		return b.String()
	}
	put("net/snmp6", 0o444, numbers("Ip6InReceives Ip6InHdrErrors Ip6InTooBigErrors Ip6InNoRoutes Ip6InAddrErrors Ip6InUnknownProtos Ip6InTruncatedPkts Ip6InDiscards Ip6InDelivers Ip6OutForwDatagrams Ip6OutRequests Ip6OutDiscards Ip6OutNoRoutes Ip6ReasmTimeout Ip6ReasmReqds Ip6ReasmOKs Ip6ReasmFails Ip6FragOKs Ip6FragFails Ip6FragCreates Ip6InMcastPkts Ip6OutMcastPkts Ip6InOctets Ip6OutOctets Ip6InMcastOctets Ip6OutMcastOctets Ip6InBcastOctets Ip6OutBcastOctets Ip6InNoECTPkts Ip6InECT1Pkts Ip6InECT0Pkts Ip6InCEPkts Ip6OutTransmits Icmp6InMsgs Icmp6InErrors Icmp6OutMsgs Icmp6OutErrors Icmp6InCsumErrors Icmp6OutRateLimitHost Icmp6InDestUnreachs Icmp6InPktTooBigs Icmp6InTimeExcds Icmp6InParmProblems Icmp6InEchos Icmp6InEchoReplies Icmp6InGroupMembQueries Icmp6InGroupMembResponses Icmp6InGroupMembReductions Icmp6InRouterSolicits Icmp6InRouterAdvertisements Icmp6InNeighborSolicits Icmp6InNeighborAdvertisements Icmp6InRedirects Icmp6InMLDv2Reports Icmp6OutDestUnreachs Icmp6OutPktTooBigs Icmp6OutTimeExcds Icmp6OutParmProblems Icmp6OutEchos Icmp6OutEchoReplies Icmp6OutGroupMembQueries Icmp6OutGroupMembResponses Icmp6OutGroupMembReductions Icmp6OutRouterSolicits Icmp6OutRouterAdvertisements Icmp6OutNeighborSolicits Icmp6OutNeighborAdvertisements Icmp6OutRedirects Icmp6OutMLDv2Reports Udp6InDatagrams Udp6NoPorts Udp6InErrors Udp6OutDatagrams Udp6RcvbufErrors Udp6SndbufErrors Udp6InCsumErrors Udp6IgnoredMulti Udp6MemErrors UdpLite6InDatagrams UdpLite6NoPorts UdpLite6InErrors UdpLite6OutDatagrams UdpLite6RcvbufErrors UdpLite6SndbufErrors UdpLite6InCsumErrors UdpLite6MemErrors", 32))
	put("net/dev_snmp6/lo", 0o444, numbers("Ip6InReceives Ip6InHdrErrors Ip6InTooBigErrors Ip6InNoRoutes Ip6InAddrErrors Ip6InUnknownProtos Ip6InTruncatedPkts Ip6InDiscards Ip6InDelivers Ip6OutForwDatagrams Ip6OutRequests Ip6OutDiscards Ip6OutNoRoutes Ip6ReasmTimeout Ip6ReasmReqds Ip6ReasmOKs Ip6ReasmFails Ip6FragOKs Ip6FragFails Ip6FragCreates Ip6InMcastPkts Ip6OutMcastPkts Ip6InOctets Ip6OutOctets Ip6InMcastOctets Ip6OutMcastOctets Ip6InBcastOctets Ip6OutBcastOctets Ip6InNoECTPkts Ip6InECT1Pkts Ip6InECT0Pkts Ip6InCEPkts Ip6OutTransmits Icmp6InMsgs Icmp6InErrors Icmp6OutMsgs Icmp6OutErrors Icmp6InCsumErrors Icmp6OutRateLimitHost Icmp6InDestUnreachs Icmp6InPktTooBigs Icmp6InTimeExcds Icmp6InParmProblems Icmp6InEchos Icmp6InEchoReplies Icmp6InGroupMembQueries Icmp6InGroupMembResponses Icmp6InGroupMembReductions Icmp6InRouterSolicits Icmp6InRouterAdvertisements Icmp6InNeighborSolicits Icmp6InNeighborAdvertisements Icmp6InRedirects Icmp6InMLDv2Reports Icmp6OutDestUnreachs Icmp6OutPktTooBigs Icmp6OutTimeExcds Icmp6OutParmProblems Icmp6OutEchos Icmp6OutEchoReplies Icmp6OutGroupMembQueries Icmp6OutGroupMembResponses Icmp6OutGroupMembReductions Icmp6OutRouterSolicits Icmp6OutRouterAdvertisements Icmp6OutNeighborSolicits Icmp6OutNeighborAdvertisements Icmp6OutRedirects Icmp6OutMLDv2Reports Udp6InDatagrams Udp6NoPorts Udp6InErrors Udp6OutDatagrams Udp6RcvbufErrors Udp6SndbufErrors Udp6InCsumErrors Udp6IgnoredMulti Udp6MemErrors UdpLite6InDatagrams UdpLite6NoPorts UdpLite6InErrors UdpLite6OutDatagrams UdpLite6RcvbufErrors UdpLite6SndbufErrors UdpLite6InCsumErrors UdpLite6MemErrors", 32))
	put("net/dev_snmp6/eth0", 0o444, numbers("Ip6InReceives Ip6InHdrErrors Ip6InTooBigErrors Ip6InNoRoutes Ip6InAddrErrors Ip6InUnknownProtos Ip6InTruncatedPkts Ip6InDiscards Ip6InDelivers Ip6OutForwDatagrams Ip6OutRequests Ip6OutDiscards Ip6OutNoRoutes Ip6ReasmTimeout Ip6ReasmReqds Ip6ReasmOKs Ip6ReasmFails Ip6FragOKs Ip6FragFails Ip6FragCreates Ip6InMcastPkts Ip6OutMcastPkts Ip6InOctets Ip6OutOctets Ip6InMcastOctets Ip6OutMcastOctets Ip6InBcastOctets Ip6OutBcastOctets Ip6InNoECTPkts Ip6InECT1Pkts Ip6InECT0Pkts Ip6InCEPkts Ip6OutTransmits Icmp6InMsgs Icmp6InErrors Icmp6OutMsgs Icmp6OutErrors Icmp6InCsumErrors Icmp6OutRateLimitHost Icmp6InDestUnreachs Icmp6InPktTooBigs Icmp6InTimeExcds Icmp6InParmProblems Icmp6InEchos Icmp6InEchoReplies Icmp6InGroupMembQueries Icmp6InGroupMembResponses Icmp6InGroupMembReductions Icmp6InRouterSolicits Icmp6InRouterAdvertisements Icmp6InNeighborSolicits Icmp6InNeighborAdvertisements Icmp6InRedirects Icmp6InMLDv2Reports Icmp6OutDestUnreachs Icmp6OutPktTooBigs Icmp6OutTimeExcds Icmp6OutParmProblems Icmp6OutEchos Icmp6OutEchoReplies Icmp6OutGroupMembQueries Icmp6OutGroupMembResponses Icmp6OutGroupMembReductions Icmp6OutRouterSolicits Icmp6OutRouterAdvertisements Icmp6OutNeighborSolicits Icmp6OutNeighborAdvertisements Icmp6OutRedirects Icmp6OutMLDv2Reports Udp6InDatagrams Udp6NoPorts Udp6InErrors Udp6OutDatagrams Udp6RcvbufErrors Udp6SndbufErrors Udp6InCsumErrors Udp6IgnoredMulti Udp6MemErrors UdpLite6InDatagrams UdpLite6NoPorts UdpLite6InErrors UdpLite6OutDatagrams UdpLite6RcvbufErrors UdpLite6SndbufErrors UdpLite6InCsumErrors UdpLite6MemErrors", 32))
	put("net/xfrm_stat", 0o444, numbers("XfrmInError XfrmInBufferError XfrmInHdrError XfrmInNoStates XfrmInStateProtoError XfrmInStateModeError XfrmInStateSeqError XfrmInStateExpired XfrmInStateMismatch XfrmInStateInvalid XfrmInTmplMismatch XfrmInNoPols XfrmInPolBlock XfrmInPolError XfrmOutError XfrmOutBundleGenError XfrmOutBundleCheckError XfrmOutNoStates XfrmOutStateProtoError XfrmOutStateModeError XfrmOutStateSeqError XfrmOutStateExpired XfrmOutPolBlock XfrmOutPolDead XfrmOutPolError XfrmFwdHdrError XfrmOutStateInvalid XfrmAcquireError", 24))
	put("net/stat/rt_cache", 0o444, "entries  in_hit   in_slow_tot in_slow_mc in_no_route in_brd   in_martian_dst in_martian_src out_hit  out_slow_tot out_slow_mc gc_total gc_ignored gc_goal_miss gc_dst_overflow in_hlist_search out_hlist_search\n"+
		strings.Repeat("00000000 00000000 00000000    00000000   00000000    00000000 00000000       00000000       00000000 00000000     00000000    00000000 00000000   00000000     00000000        00000000        00000000        \n", cpus))
	for _, name := range []string{"netfilter/nf_log", "ip_tables_names", "ip6_tables_names"} {
		put("net/"+name, 0o440, "")
	}

	put("bus/pci/devices", 0o444, pciDevices)
	for _, slot := range []string{"00.0", "01.0", "01.1", "01.3", "02.0", "03.0", "04.0", "05.0"} {
		put("bus/pci/00/"+slot, 0o644, "")
	}
	put("bus/input/devices", 0o444, "I: Bus=0019 Vendor=0000 Product=0001 Version=0000\nN: Name=\"Power Button\"\nP: Phys=LNXPWRBN/button/input0\nS: Sysfs=/devices/LNXSYSTM:00/LNXPWRBN:00/input/input0\nU: Uniq=\nH: Handlers=kbd event0 \nB: PROP=0\nB: EV=3\nB: KEY=10000000000000 0\n\nI: Bus=0011 Vendor=0001 Product=0001 Version=ab41\nN: Name=\"AT Translated Set 2 keyboard\"\nP: Phys=isa0060/serio0/input0\nS: Sysfs=/devices/platform/i8042/serio0/input/input1\nU: Uniq=\nH: Handlers=sysrq kbd event1 leds \nB: PROP=0\nB: EV=120013\nB: KEY=402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe\nB: MSC=10\nB: LED=7\n\n")
	put("bus/input/handlers", 0o444, "N: Number=0 Name=rfkill\nN: Number=1 Name=kbd\nN: Number=2 Name=sysrq (filter)\nN: Number=3 Name=evdev Minor=64\nN: Number=4 Name=mousedev Minor=32\nN: Number=5 Name=leds\nN: Number=6 Name=joydev Minor=0\n")
	fs.PutGenerated("/proc/driver/rtc", vfs.Info{Perm: 0o444}, func() []byte {
		now := time.Now().UTC()
		return []byte("rtc_time\t: " + now.Format("15:04:05") + "\nrtc_date\t: " + now.Format("2006-01-02") + "\nalrm_time\t: 00:00:00\nalrm_date\t: 1970-01-01\nalarm_IRQ\t: no\nalrm_pending\t: no\nupdate IRQ enabled\t: no\nperiodic IRQ enabled\t: no\nperiodic IRQ frequency\t: 1024\nmax user IRQ frequency\t: 64\n24hr\t\t: yes\nperiodic_IRQ\t: no\nupdate_IRQ\t: no\nHPET_emulated\t: yes\nBCD\t\t: yes\nDST_enable\t: no\nperiodic_freq\t: 1024\nbatt_status\t: okay\n")
	})
	put("fs/ext4/vda1/options", 0o444, "rw\ndelalloc\nbarrier\nuser_xattr\nacl\nresuid=0\nresgid=0\nerrors=remount-ro\ncommit=30\nmin_batch_time=0\nmax_batch_time=15000\nstripe=0\ndata=ordered\ninode_readahead_blks=32\ninit_itable=10\nmax_dir_size_kb=0\n")
	put("fs/ext4/vda1/mb_groups", 0o444, "")
	put("fs/jbd2/vda1-8/info", 0o444, "20331 transactions (20307 requested), each up to 4096 blocks\naverage: \n  0ms waiting for transaction\n  0ms request delay\n  1196ms running transaction\n  0ms transaction was being locked\n  0ms flushing data (in ordered mode)\n  4ms logging transaction\n  1201us average transaction commit time\n  40 handles per transaction\n  8 blocks per transaction\n  9 logged blocks per transaction\n")
	put("scsi/scsi", 0o644, "Attached devices:\nHost: scsi1 Channel: 00 Id: 00 Lun: 00\n  Vendor: QEMU     Model: QEMU DVD-ROM     Rev: 2.5+\n  Type:   CD-ROM                           ANSI  SCSI revision: 05\n")
	put("scsi/device_info", 0o644, "")
	for _, irq := range []string{"0", "1", "6", "8", "9", "11", "12", "14", "15", "24", "25", "26", "27", "28"} {
		for name, text := range map[string]string{"affinity_hint": "0\n", "effective_affinity": "1\n", "effective_affinity_list": "0\n", "node": "-1\n", "smp_affinity": "f\n", "smp_affinity_list": "0-3\n"} {
			put("irq/"+irq+"/"+name, 0o444, text)
		}
	}
	put("irq/default_smp_affinity", 0o644, "f\n")
	put("acpi/wakeup", 0o644, "Device\tS-state\t  Status   Sysfs node\n")
	put("locks", 0o444, "1: FLOCK  ADVISORY  WRITE 702 00:19:1171 0 EOF\n2: POSIX  ADVISORY  WRITE 619 00:19:1093 0 0\n3: FLOCK  ADVISORY  WRITE 672 00:19:1102 0 EOF\n")
	put("mdstat", 0o444, "Personalities : [raid0] [raid1] [raid6] [raid5] [raid4] [raid10] \nunused devices: <none>\n")
	put("mtrr", 0o644, "reg00: base=0x0c0000000 ( 3072MB), size= 1024MB, count=1: uncachable\n")
	put("bootconfig", 0o444, "")
	for _, name := range []string{"kpagecgroup", "kpagecount", "kpageflags"} {
		put(name, 0o400, "")
	}
	put("latency_stats", 0o644, "Latency Top version : v0.1\n")
	put("pagetypeinfo", 0o400, "Page block order: 9\nPages per block:  512\n\n")
	put("dynamic_debug/control", 0o644, "# filename:lineno [module]function flags format\n")

	// What belongs to the network is seen through the process that asks.
	fs.Share("/proc/net", "/proc/1/net")
	fs.Delete("/proc/net")
	fs.Put("/proc/net", vfs.Info{Kind: vfs.Symlink, Target: "self/net"}, "")
}

const pciDevices = "0000\t80861237\t0\t               0\t               0\t               0\t               0\t               0\t               0\t               0\t               0\t               0\t               0\t               0\t               0\t               0\t               0\n" +
	"0018\t1af41000\ta\t            c061\t        febc0000\t               0\t               0\t        fe000004\t               0\t        feb80000\t              20\t            1000\t               0\t               0\t            4000\t               0\t           40000\tvirtio-pci\n" +
	"0020\t1af41001\tb\t            c001\t        febc1000\t               0\t               0\t        fe004004\t               0\t               0\t              40\t            1000\t               0\t               0\t            4000\t               0\t               0\tvirtio-pci\n"
