package shell

import (
	"encoding/binary"
	"encoding/hex"
	"io"
	"strings"

	"honeypot/internal/vfs"
)

// What the disk and the memory look like when they are read directly.

type rawDevice struct {
	size, pos int64
	parts     []rawPart
	end       error
}

type rawPart struct {
	at   int64
	data []byte
}

func (d *rawDevice) Read(p []byte) (int, error) {
	if d.pos >= d.size {
		return 0, d.end
	}
	n := int(min(int64(len(p)), d.size-d.pos))
	clear(p[:n])
	for _, part := range d.parts {
		if from := part.at - d.pos; from < int64(n) && from+int64(len(part.data)) > 0 {
			copy(p[max(from, 0):n], part.data[max(-from, 0):])
		}
	}
	d.pos += int64(n)
	return n, nil
}

func (d *rawDevice) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += d.pos
	case io.SeekEnd:
		offset += d.size
	}
	if offset < 0 {
		return 0, vfs.Error("Invalid argument")
	}
	d.pos = offset
	return offset, nil
}

// rawDisk returns what is on a block device, or nil if it is none of ours.
func (sh *Shell) rawDisk(name string) *rawDevice {
	size, ok := disks[name]
	if !ok || name == "sr0" {
		return nil
	}
	le := binary.LittleEndian
	id := func(text string) []byte {
		b, _ := hex.DecodeString(strings.ReplaceAll(sh.Host.uuid(text), "-", ""))
		return b
	}
	guid := func(text string) []byte { // the first three groups are swapped
		b := id(text)
		b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7] = b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]
		return b
	}
	var parts []rawPart
	add := func(at int64, data []byte) { parts = append(parts, rawPart{at, data}) }
	root := func(at int64) {
		blocks := disks["vda1"] / 4
		b := make([]byte, 1024)
		booted := uint32(sh.Host.boot.Unix())
		for offset, v := range map[int]uint32{0: 10321920, 4: uint32(blocks), 8: uint32(blocks / 24), 12: uint32(blocks * 9 / 10), 16: 10212481, 20: 0, 24: 2, 28: 2, 32: 32768, 36: 32768, 40: 16128,
			44: booted, 48: booted + 3, 64: booted - 86400*30, 76: 1, 84: 11, 92: 0x3c, 96: 0x2c2, 100: 0x46b} {
			le.PutUint32(b[offset:], v)
		}
		le.PutUint16(b[52:], 5)
		le.PutUint16(b[54:], 0xffff)
		le.PutUint16(b[56:], 0xef53)
		le.PutUint16(b[58:], 1)
		le.PutUint16(b[60:], 1)
		le.PutUint16(b[88:], 256)
		copy(b[104:], id("disk"))
		copy(b[120:], "cloudimg-rootfs")
		copy(b[136:], "/")
		add(at+1024, b)
	}
	efi := func(at int64) {
		b := make([]byte, 512)
		copy(b, "\xeb\x58\x90mkfs.fat\x00\x02\x01\x20\x00\x02\x00\x00\x00\x00\xf8\x00\x00\x3f\x00\xff\x00\x00\x28\x00\x00\x00\x50\x03\x00\x84\x06")
		copy(b[66:], "\x29\x00\x00\x00\x00UEFI       FAT32   \x0e\x1f\xbe\x77\x7c\xac\x22\xc0\x74\x0b\x56\xb4\x0e\xbb\x07\x00\xcd\x10\x5e\xeb\xf0\x32\xe4\xcd\x16\xcd\x19\xeb\xfeThis is not a bootable disk.  Please insert a bootable floppy and\r\npress any key to try again ... \r\n")
		volume := sh.Host.keyed("efi")
		b[67], b[68], b[69], b[70] = volume[3], volume[2], volume[1], volume[0]
		b[510], b[511] = 0x55, 0xaa
		add(at, b)
	}
	switch name {
	case "vda1":
		root(0)
	case "vda15":
		efi(0)
	case "vda":
		boot := make([]byte, 512)
		copy(boot, "\xeb\x63\x90")
		copy(boot[0x5a:], "\x00\x08\x00\x00\x00\x00\x00\x00\xff\xfa\x90\x90\xf6\xc2\x80\x74\x05\xf6\xc2\x70\x74\x02\xb2\x80\xea\x79\x7c\x00\x00\x31\xc0\x8e\xd8\x8e\xd0\xbc\x00\x20\xfb\xa0\x64\x7c\x3c\xff\x74\x02\x88\xc2\x52")
		copy(boot[0x180:], "GRUB \x00Geom\x00Hard Disk\x00Read\x00 Error\r\n\x00")
		copy(boot[446:], "\x00\x00\x02\x00\xee\xff\xff\xff\x01\x00\x00\x00\xff\xff\xff\x09")
		boot[510], boot[511] = 0x55, 0xaa
		add(0, boot)
		sectors := uint64(size * 2)
		header := make([]byte, 92)
		copy(header, "EFI PART\x00\x00\x01\x00\x5c\x00\x00\x00")
		copy(header[16:], id("crc")[:4])
		for offset, v := range map[int]uint64{24: 1, 32: sectors - 1, 40: 34, 48: sectors - 34, 72: 2} {
			le.PutUint64(header[offset:], v)
		}
		copy(header[56:], guid("table"))
		le.PutUint32(header[80:], 128)
		le.PutUint32(header[84:], 128)
		copy(header[88:], id("crc2")[:4])
		add(512, header)
		for i, p := range []struct {
			kind        string
			first, last uint64
			slot        int64
		}{{"\xaf\x3d\xc6\x0f\x83\x84\x72\x47\x8e\x79\x3d\x69\xd8\x47\x7d\xe4", 2099200, sectors - 34, 0}, {"Hah!IdontNeedEFI", 2048, 10239, 13}, {"\x28\x73\x2a\xc1\x1f\xf8\xd2\x11\xba\x4b\x00\xa0\xc9\x3e\xc9\x3b", 10240, 227327, 14}} {
			entry := make([]byte, 128)
			copy(entry, p.kind)
			copy(entry[16:], guid("part"+itoa(i)))
			le.PutUint64(entry[32:], p.first)
			le.PutUint64(entry[40:], p.last)
			add(1024+p.slot*128, entry)
		}
		efi(10240 * 512)
		root(2099200 * 512)
	}
	return &rawDevice{size: size << 10, parts: parts, end: io.EOF}
}

// rawMemory is /dev/mem, of which Linux shows no more than the first MiB.
func rawMemory() *rawDevice {
	vectors := []byte(strings.Repeat("\x53\xff\x00\xf0", 256))
	for vector, to := range map[int]string{2: "\xc3\xe2\x00\xf0", 8: "\xa5\xfe\x00\xf0", 9: "\x87\xe9\x00\xf0", 14: "\x57\xef\x00\xf0", 16: "\x00\x56\x00\xc0", 17: "\x4d\xf8\x00\xf0", 18: "\x41\xf8\x00\xf0", 19: "\xfe\xe3\x00\xf0", 25: "\xf2\xe6\x00\xf0"} {
		copy(vectors[4*vector:], to)
	}
	return &rawDevice{size: 1 << 20, parts: []rawPart{{0, vectors}, {0xf5b00, []byte("RSD PTR \x00BOCHS \x00")}, {0xffff0, []byte("\xea\x5b\xe0\x00\xf0\x30\x34\x2f\x30\x31\x2f\x31\x34\x00\xfc\x00")}}, end: vfs.Error("Operation not permitted")}
}
