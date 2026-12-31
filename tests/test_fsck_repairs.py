#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Offline fsck repair regressions using disposable 64 MiB regular files.

Run after building: python3 tests/test_fsck_repairs.py --build-dir .
No mounts, root privileges, external images, or third-party packages are needed.
The fixture parser only handles the fresh, uncompressed images made here.
"""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest


IMAGE_SIZE = 64 * 1024 * 1024
BUILD_DIR = Path(__file__).resolve().parents[1]


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def command(name, *args):
    binary = BUILD_DIR / "src" / name
    if not binary.is_file():
        binary = BUILD_DIR / name
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    return subprocess.run([str(binary), *map(str, args)], input=b"",
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env=env, timeout=30, check=False)


class Image:
    def __init__(self, path):
        self.path = path
        boot = self.read(0, 512)
        require(boot[3:11] == b"NTFS    ", "invalid fixture boot sector")
        self.sector_size = u16(boot, 11)
        self.cluster_size = self.sector_size * boot[13]
        self.nr_clusters = u64(boot, 40) // boot[13]
        code = struct.unpack_from("<b", boot, 64)[0]
        self.record_size = 1 << -code if code < 0 else code * self.cluster_size
        self.mft_offset = u64(boot, 48) * self.cluster_size
        self.mirror_offset = u64(boot, 56) * self.cluster_size
        record = self.unprotect(self.read(self.mft_offset, self.record_size))
        self.mft_runs, self.mft_size = self.data_stream(record)

    def read(self, offset, size):
        require(0 <= offset <= IMAGE_SIZE and 0 <= size <= IMAGE_SIZE - offset,
                "fixture read outside image")
        with self.path.open("rb") as stream:
            stream.seek(offset)
            data = stream.read(size)
        require(len(data) == size, "short fixture read")
        return data

    def write(self, offset, data):
        require(0 <= offset <= IMAGE_SIZE and len(data) <= IMAGE_SIZE - offset,
                "fixture write outside image")
        with self.path.open("r+b") as stream:
            stream.seek(offset)
            require(stream.write(data) == len(data), "short fixture write")

    def unprotect(self, raw):
        record = bytearray(raw)
        require(record[:4] == b"FILE", "fixture record is not FILE")
        usa, count = struct.unpack_from("<HH", record, 4)
        require(count == self.record_size // self.sector_size + 1 and
                usa + 2 * count <= self.record_size, "invalid fixture fixup")
        for sector in range(1, count):
            tail = sector * self.sector_size - 2
            require(record[tail:tail + 2] == record[usa:usa + 2],
                    "fixture fixup mismatch")
            record[tail:tail + 2] = record[usa + 2 * sector:usa + 2 * sector + 2]
        return record

    def record(self, number):
        raw = self.read_stream(self.mft_runs, number * self.record_size,
                               self.record_size)
        return self.unprotect(raw)

    def protect(self, record):
        record = bytearray(record)
        usa, count = struct.unpack_from("<HH", record, 4)
        for sector in range(1, count):
            tail = sector * self.sector_size - 2
            record[usa + 2 * sector:usa + 2 * sector + 2] = record[tail:tail + 2]
            record[tail:tail + 2] = record[usa:usa + 2]
        return record

    def write_record(self, number, record):
        self.write_stream(self.mft_runs, number * self.record_size,
                          self.protect(record))

    def mirror_record(self, number):
        return self.unprotect(self.read(self.mirror_offset +
                                        number * self.record_size,
                                        self.record_size))

    def write_both_records(self, number, record):
        self.write_record(number, record)
        self.write(self.mirror_offset + number * self.record_size,
                   self.protect(record))

    def stream(self, number):
        record = self.record(number)
        offset = self.attr(record)
        return self.read_stream(self.runs(record, offset), 0,
                                u64(record, offset + 48))

    @staticmethod
    def attrs(record):
        offset, used = u16(record, 20), u32(record, 24)
        require(48 <= offset <= used <= len(record), "invalid fixture attributes")
        while offset + 16 <= used and u32(record, offset) != 0xffffffff:
            length = u32(record, offset + 4)
            require(length >= 24 and length % 8 == 0 and length <= used - offset,
                    "invalid fixture attribute length")
            name_len, name_off = record[offset + 9], u16(record, offset + 10)
            require(not name_len or name_off + 2 * name_len <= length,
                    "invalid fixture attribute name")
            name = record[offset + name_off:offset + name_off + 2 * name_len]
            yield offset, u32(record, offset), bytes(name).decode("utf-16le")
            offset += length

    @classmethod
    def attr(cls, record, attr_type=0x80, name=""):
        return next(offset for offset, typ, stream in cls.attrs(record)
                    if (typ, stream) == (attr_type, name))

    @staticmethod
    def runs(record, offset, allow_holes=False):
        require(record[offset + 8] == 1, "fixture stream is resident")
        end = offset + u32(record, offset + 4)
        pos = offset + u16(record, offset + 32)
        result = []
        vcn = lcn = 0
        while pos < end and record[pos]:
            sizes = record[pos]
            pos += 1
            count_size, delta_size = sizes & 15, sizes >> 4
            require(1 <= count_size <= 8 and 0 <= delta_size <= 8 and
                    (delta_size or allow_holes) and
                    pos + count_size + delta_size <= end,
                    "invalid fixture mapping pairs")
            count = int.from_bytes(record[pos:pos + count_size], "little")
            pos += count_size
            if delta_size:
                lcn += int.from_bytes(record[pos:pos + delta_size], "little", signed=True)
            pos += delta_size
            require(count > 0 and lcn >= 0, "invalid fixture run")
            result.append((vcn, lcn if delta_size else -1, count))
            vcn += count
        require(pos < end and record[pos] == 0, "missing mapping pairs terminator")
        return result

    @classmethod
    def data_stream(cls, record):
        offset = cls.attr(record)
        return cls.runs(record, offset), u64(record, offset + 48)

    def spans(self, runs, offset, size):
        end = offset + size
        for vcn, lcn, count in runs:
            start, stop = vcn * self.cluster_size, (vcn + count) * self.cluster_size
            if start <= offset < stop:
                length = min(stop, end) - offset
                yield lcn * self.cluster_size + offset - start, length
                offset += length
                if offset == end:
                    return
        require(offset == end, "fixture stream range not mapped")

    def read_stream(self, runs, offset, size):
        return b"".join(self.read(pos, count) for pos, count in
                        self.spans(runs, offset, size))

    def write_stream(self, runs, offset, data):
        consumed = 0
        for pos, count in self.spans(runs, offset, len(data)):
            self.write(pos, data[consumed:consumed + count])
            consumed += count

    def find(self, name):
        for number in range(self.mft_size // self.record_size):
            record = self.record(number)
            if not u16(record, 22) & 1:
                continue
            for offset, typ, _ in self.attrs(record):
                if typ != 0x30:
                    continue
                value = offset + u16(record, offset + 20)
                length = record[value + 64]
                actual = bytes(record[value + 66:value + 66 + length * 2])
                if actual.decode("utf-16le") == name:
                    return number
        raise AssertionError("fixture file not found: " + name)


class RepairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = tempfile.TemporaryDirectory(prefix="ntfsck-repairs-")
        cls.directory = Path(cls.workspace.name)
        cls.pristine = cls.directory / "pristine.img"
        with cls.pristine.open("wb") as stream:
            stream.truncate(IMAGE_SIZE)
        result = command("mkntfs", "-F", "-Q", cls.pristine)
        require(result.returncode == 0, result.stderr.decode(errors="replace"))
        source = Path(__file__).resolve().with_name("fsck_orphan_fixture.c")
        cls.orphan_fixture = cls.directory / "fsck_orphan_fixture"
        result = subprocess.run(
            ["cc", "-O2", "-I", str(source.parents[1] / "include"),
             "-I", str(BUILD_DIR), str(source),
             str(BUILD_DIR / "libntfs" / ".libs" / "libntfs.a"),
             "-o", str(cls.orphan_fixture)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        require(result.returncode == 0, result.stderr.decode(errors="replace"))
        cls.bad_sector_preload = cls.directory / "bad_sector_preload.so"
        result = subprocess.run(
            ["cc", "-O2", "-shared", "-fPIC",
             str(source.with_name("bad_sector_preload.c")), "-ldl",
             "-o", str(cls.bad_sector_preload)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        require(result.returncode == 0, result.stderr.decode(errors="replace"))

    @classmethod
    def tearDownClass(cls):
        cls.workspace.cleanup()

    def setUp(self):
        self.image = self.directory / "case.img"
        shutil.copyfile(self.pristine, self.image)

    def check_result(self, result, code):
        output = (result.stdout + result.stderr).decode(errors="replace")
        self.assertEqual(result.returncode, code, output)
        return output

    def add_file(self, name, data):
        source = self.directory / "input.bin"
        source.write_bytes(data)
        self.check_result(command("ntfscp", self.image, source, "/" + name), 0)
        fixture = Image(self.image)
        return fixture, fixture.find(name)

    def check_only(self, code):
        before = hashlib.sha256(self.image.read_bytes()).digest()
        result = command("ntfsck", "-n", self.image)
        self.assertEqual(hashlib.sha256(self.image.read_bytes()).digest(), before)
        return self.check_result(result, code)

    def mft_bitmap_used(self, fixture, number):
        record = fixture.record(0)
        offset = fixture.attr(record, 0xb0)
        if record[offset + 8]:
            value = fixture.read_stream(fixture.runs(record, offset),
                                        number // 8, 1)[0]
        else:
            value = record[offset + u16(record, offset + 20) + number // 8]
        return bool(value & (1 << (number % 8)))

    def test_device_without_ntfs_is_refused(self):
        fat = bytearray(512)
        fat[0:3] = b"\xeb\x3c\x90"
        fat[3:11] = b"MSDOS5.0"
        fat[510:512] = b"\x55\xaa"
        for case, sector in (("blank", bytes(512)), ("fat", bytes(fat))):
            with self.subTest(case=case):
                with self.image.open("wb") as stream:
                    stream.truncate(16 << 20)
                    stream.write(sector)
                before = hashlib.sha256(self.image.read_bytes()).digest()
                for args in (("-n",), ("-a", "-f")):
                    output = self.check_result(command("ntfsck", *args, self.image),
                                               8)
                    self.assertIn("does not contain an NTFS filesystem", output)
                    self.assertNotIn("Fix it?", output)
                self.assertEqual(hashlib.sha256(self.image.read_bytes()).digest(), before)

    def test_recoverable_mft_fixup_keeps_file_and_clusters(self):
        payload = bytes(range(256)) * 64
        for damage in ("fixup", "baad"):
            with self.subTest(damage=damage):
                shutil.copyfile(self.pristine, self.image)
                fixture, number = self.add_file("payload.bin", payload)
                runs, _ = fixture.data_stream(fixture.record(number))
                offset = 6 if damage == "fixup" else 0
                value = b"\0\0" if damage == "fixup" else b"BAAD"
                fixture.write_stream(fixture.mft_runs,
                                     number * fixture.record_size + offset,
                                     value)
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                repaired = Image(self.image)
                self.assertTrue(self.mft_bitmap_used(repaired, number))
                for _, lcn, count in runs:
                    for cluster in range(lcn, lcn + count):
                        self.assertTrue(self.bitmap_cluster_used(repaired, cluster))
                result = command("ntfscat", self.image, "/payload.bin")
                self.check_result(result, 0)
                self.assertEqual(result.stdout, payload)
                self.check_only(0)

    def test_declined_mft_fixup_preserves_allocation(self):
        payload = bytes(range(256)) * 64
        fixture, number = self.add_file("payload.bin", payload)
        runs, _ = fixture.data_stream(fixture.record(number))
        fixture.write_stream(fixture.mft_runs, number * fixture.record_size + 6,
                             b"\0\0")
        result = subprocess.run(
            [str(BUILD_DIR / "src" / "ntfsck"), "-r", str(self.image)],
            input=b"n\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30, check=False)
        self.check_result(result, 4)
        current = Image(self.image)
        self.assertTrue(self.mft_bitmap_used(current, number))
        for _, lcn, count in runs:
            for cluster in range(lcn, lcn + count):
                self.assertTrue(self.bitmap_cluster_used(current, cluster))

    def test_declined_orphan_recovery_preserves_allocation(self):
        payload = bytes(range(256)) * 64
        fixture, number = self.add_file("payload.bin", payload)
        runs, _ = fixture.data_stream(fixture.record(number))
        result = subprocess.run(
            [str(self.orphan_fixture), str(self.image), "/payload.bin"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.check_result(result, 0)
        result = subprocess.run(
            [str(BUILD_DIR / "src" / "ntfsck"), "-r", str(self.image)],
            input=b"y\nn\nn\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30, check=False)
        self.check_result(result, 4)
        current = Image(self.image)
        self.assertTrue(self.mft_bitmap_used(current, number))
        for _, lcn, count in runs:
            for cluster in range(lcn, lcn + count):
                self.assertTrue(self.bitmap_cluster_used(current, cluster))
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        result = command("ntfscat", self.image, "/payload.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, payload)
        self.check_only(0)

    def test_backup_boot_sector_is_checked_and_repaired(self):
        for damage in ("missing", "serial"):
            with self.subTest(damage=damage):
                shutil.copyfile(self.pristine, self.image)
                fixture = Image(self.image)
                offset = IMAGE_SIZE - fixture.sector_size
                if damage == "missing":
                    fixture.write(offset, bytes(fixture.sector_size))
                else:
                    fixture.write(offset + 72, bytes(8))
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                self.assertEqual(fixture.read(0, fixture.sector_size),
                                 fixture.read(offset, fixture.sector_size))
                self.check_only(0)

    def test_truncated_image_does_not_require_backup_boot_sector(self):
        fixture = Image(self.image)
        for tail in (fixture.sector_size // 2, 2 * fixture.cluster_size):
            with self.subTest(tail=tail):
                shutil.copyfile(self.pristine, self.image)
                size = IMAGE_SIZE - tail
                os.truncate(self.image, size)
                self.check_only(0)
                self.check_result(command("ntfsck", "-a", self.image), 0)
                self.assertEqual(self.image.stat().st_size, size)

    def test_boot_file_must_map_cluster_zero(self):
        for damage in ("moved", "resident"):
            with self.subTest(damage=damage):
                shutil.copyfile(self.pristine, self.image)
                fixture = Image(self.image)
                boot = fixture.read(0, 8192)
                record = fixture.record(7)
                offset = fixture.attr(record)
                if damage == "moved":
                    pairs = offset + u16(record, offset + 32)
                    record[pairs:pairs + 8] = bytes.fromhex("2102003000000000")
                else:
                    record[offset + 8] = 0
                    struct.pack_into("<IHBB", record, offset + 16, 0, 24, 0, 0)
                fixture.write_record(7, record)
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                repaired = Image(self.image)
                record = repaired.record(7)
                offset = repaired.attr(record)
                clusters = max(1, 8192 // repaired.cluster_size)
                self.assertEqual(repaired.runs(record, offset, True),
                                 [(0, 0, clusters)])
                self.assertEqual(u64(record, offset + 48), 8192)
                for cluster in range(clusters):
                    self.assertTrue(self.bitmap_cluster_used(repaired, cluster))
                self.assertEqual(repaired.read(0, 8192), boot)
                self.check_only(0)

    def test_unknown_attribute_type_is_deleted(self):
        fixture, number = self.add_file("unknown.bin", b"resident payload")
        record = fixture.record(number)
        offset = fixture.attr(record)
        struct.pack_into("<I", record, offset, 0x1100)
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        repaired = Image(self.image)
        record = repaired.record(number)
        self.assertNotIn(0x1100, [typ for _, typ, _ in repaired.attrs(record)])
        self.check_only(0)

    def test_zero_attribute_type_is_deleted(self):
        fixture, number = self.add_file("zero.bin", b"resident payload")
        record = fixture.record(number)
        struct.pack_into("<I", record, fixture.attr(record), 0)
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        self.assertEqual([typ for _, typ, _ in Image.attrs(record)],
                         [0x10, 0x30, 0x50, 0x80])
        self.check_only(0)

    def test_zero_gap_before_end_marker_is_handled(self):
        fixture, number = self.add_file("gap.bin", b"x")
        record = fixture.record(number)
        start = u16(record, 20)
        record[start:start + 24] = bytes(16) + b"\xff\xff\xff\xff\0\0\0\0"
        struct.pack_into("<I", record, 24, start + 24)
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.check_only(0)

    def test_zeroed_attribute_area_is_not_truncated(self):
        fixture, number = self.add_file("free.bin", b"free payload")
        self.check_result(command("ntfsck", "-a", self.image), 0)
        record = fixture.record(number)
        start = u16(record, 20)
        record[start:] = bytes(len(record) - start)
        struct.pack_into("<H", record, 22, 0)
        fixture.write_record(number, record)
        result = command("ntfsck", "-a", self.image)
        self.assertNotIn("bad length", (result.stdout + result.stderr).decode())
        self.assertEqual(u16(Image(self.image).record(number), 22), 0)

    def test_badly_linked_attribute_is_truncated(self):
        for length in (0, 0x1004, 0x10000):
            with self.subTest(length=length):
                shutil.copyfile(self.pristine, self.image)
                fixture, number = self.add_file("linked.bin", b"resident")
                record = fixture.record(number)
                struct.pack_into("<I", record, fixture.attr(record) + 4, length)
                fixture.write_record(number, record)
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                repaired = Image(self.image)
                record = repaired.record(number)
                types = [typ for _, typ, _ in repaired.attrs(record)]
                self.assertEqual(types, [0x10, 0x30, 0x50, 0x80])
                self.assertEqual(u32(record, repaired.attr(record) + 16), 0)
                result = command("ntfscat", self.image, "/linked.bin")
                self.check_result(result, 0)
                self.assertEqual(result.stdout, b"")
                self.check_only(0)

    def test_corrupt_nonresident_header_is_deleted(self):
        for field, value in ((8, b"\x02"), (32, b"\x44\x00")):
            with self.subTest(field=field):
                shutil.copyfile(self.pristine, self.image)
                fixture, number = self.add_file("header.bin", b"x" * 20000)
                record = fixture.record(number)
                offset = fixture.attr(record) + field
                record[offset:offset + len(value)] = value
                fixture.write_record(number, record)
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                repaired = Image(self.image)
                record = repaired.record(number)
                self.assertEqual(record[repaired.attr(record) + 8], 0)
                result = command("ntfscat", self.image, "/header.bin")
                self.check_result(result, 0)
                self.assertEqual(result.stdout, b"")
                self.check_only(0)

    def insert_attr_copy(self, fixture, record, attr_type=0x80):
        offset = fixture.attr(record, attr_type)
        copy = bytearray(record[offset:offset + u32(record, offset + 4)])
        struct.pack_into("<H", copy, 14, u16(record, 40))
        struct.pack_into("<H", record, 40, u16(record, 40) + 1)
        end = u32(record, 24) - 8
        record[end:end + len(copy) + 8] = copy + b"\xff\xff\xff\xff\0\0\0\0"
        struct.pack_into("<I", record, 24, end + len(copy) + 8)

    def test_duplicate_attribute_is_deleted(self):
        fixture, number = self.add_file("dup.bin", b"dup payload")
        record = fixture.record(number)
        self.insert_attr_copy(fixture, record)
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        self.assertEqual([typ for _, typ, _ in Image.attrs(record)],
                         [0x10, 0x30, 0x50, 0x80])
        result = command("ntfscat", self.image, "/dup.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, b"dup payload")
        self.check_only(0)

    def test_unordered_attributes_are_sorted(self):
        fixture, number = self.add_file("order.bin", b"order payload")
        record = fixture.record(number)
        start = u16(record, 20)
        parts = [bytes(record[offset:offset + u32(record, offset + 4)])
                 for offset, _, _ in Image.attrs(record)]
        parts[2], parts[3] = parts[3], parts[2]
        blob = b"".join(parts)
        record[start:start + len(blob)] = blob
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        self.assertEqual([typ for _, typ, _ in Image.attrs(record)],
                         [0x10, 0x30, 0x50, 0x80])
        result = command("ntfscat", self.image, "/order.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, b"order payload")
        self.check_only(0)

    def test_attribute_name_with_nul_is_deleted(self):
        fixture, number = self.add_file("stream.bin", b"main data")
        source = self.directory / "input.bin"
        source.write_bytes(b"stream data")
        self.check_result(command("ntfscp", "-N", "ab", self.image, source,
                                  "/stream.bin"), 0)
        fixture = Image(self.image)
        record = fixture.record(number)
        offset = fixture.attr(record, 0x80, "ab")
        name = offset + u16(record, offset + 10)
        record[name + 2:name + 4] = b"\0\0"
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        self.assertEqual([(typ, name) for _, typ, name in Image.attrs(record)],
                         [(0x10, ""), (0x30, ""), (0x50, ""), (0x80, "")])
        result = command("ntfscat", self.image, "/stream.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, b"main data")
        self.check_only(0)

    def test_wrong_record_number_is_corrected(self):
        fixture, number = self.add_file("number.bin", b"number payload")
        record = fixture.record(number)
        self.assertEqual(u32(record, 44), number)
        struct.pack_into("<I", record, 44, number + 7)
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(u32(Image(self.image).record(number), 44), number)
        result = command("ntfscat", self.image, "/number.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, b"number payload")
        self.check_only(0)

    def add_ea(self, fixture, number, info):
        record = fixture.record(number)
        entry = struct.pack("<IBBH", 16, 0, 4, 2) + b"USER\0v1" + b"\0"
        end = u32(record, 24) - 8
        instance = u16(record, 40)
        attrs = b""
        for typ, value in ((0xd0, info), (0xe0, entry)):
            length = 24 + ((len(value) + 7) & ~7)
            attrs += struct.pack("<IIBBHHHIHBB", typ, length, 0, 0, 24, 0,
                                 instance, len(value), 24, 0, 0)
            attrs += value + bytes(length - 24 - len(value))
            instance += 1
        record[end:end + len(attrs) + 8] = attrs + b"\xff\xff\xff\xff\0\0\0\0"
        struct.pack_into("<I", record, 24, end + len(attrs) + 8)
        struct.pack_into("<H", record, 40, instance)
        fixture.write_record(number, record)

    def test_ea_information_is_recomputed(self):
        good = struct.pack("<HHI", 11, 0, 16)
        fixture, number = self.add_file("ea.bin", b"ea payload")
        self.add_ea(fixture, number, good)
        self.check_only(0)
        record = fixture.record(number)
        offset = fixture.attr(record, 0xd0)
        value = offset + u16(record, offset + 20)
        record[value:value + 8] = struct.pack("<HHI", 40, 3, 16)
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        offset = Image.attr(record, 0xd0)
        value = offset + u16(record, offset + 20)
        self.assertEqual(bytes(record[value:value + 8]), good)
        Image.attr(record, 0xe0)
        self.check_only(0)

    def test_missing_directory_index_bitmap_is_recreated(self):
        fixture, _ = self.add_file("kept.bin", b"kept")
        record = fixture.record(5)
        offset = fixture.attr(record, 0xb0, "$I30")
        length = u32(record, offset + 4)
        used = u32(record, 24)
        record[offset:used - length] = record[offset + length:used]
        record[used - length:used] = bytes(length)
        struct.pack_into("<I", record, 24, used - length)
        fixture.write_record(5, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        repaired = Image(self.image)
        repaired.attr(repaired.record(5), 0xb0, "$I30")
        result = command("ntfscat", self.image, "/kept.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, b"kept")
        self.check_only(0)

    def test_duplicate_instance_tags_are_renumbered(self):
        fixture, number = self.add_file("instance.bin", b"instance payload")
        record = fixture.record(number)
        si = fixture.attr(record, 0x10)
        data = fixture.attr(record)
        record[data + 14:data + 16] = record[si + 14:si + 16]
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        tags = [u16(record, offset + 14) for offset, _, _ in Image.attrs(record)]
        self.assertEqual(len(tags), len(set(tags)))
        self.assertLess(max(tags), u16(record, 40))
        result = command("ntfscat", self.image, "/instance.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, b"instance payload")
        self.check_only(0)

    def plant_security_id(self, fixture, number, security_id):
        record = fixture.record(number)
        si = fixture.attr(record, 0x10)
        length, value_length = u32(record, si + 4), u32(record, si + 16)
        self.assertEqual(value_length, 48)
        used = u32(record, 24)
        end = si + length
        record[end + 24:used + 24] = record[end:used]
        value = si + u16(record, si + 20)
        record[value + 48:value + 72] = struct.pack("<IIQQ", 0, security_id, 0, 0)
        struct.pack_into("<I", record, si + 4, length + 24)
        struct.pack_into("<I", record, si + 16, 72)
        struct.pack_into("<I", record, 24, used + 24)
        fixture.write_record(number, record)
        return value

    def test_undefined_security_id_is_replaced(self):
        fixture, number = self.add_file("secid.bin", b"secid")
        value = self.plant_security_id(fixture, number, 0x9999)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        self.assertEqual(u32(record, value + 52), 0x100)
        self.check_only(0)

    def test_streams_differing_in_case_are_kept(self):
        fixture, number = self.add_file("streams.bin", b"main")
        source = self.directory / "stream.bin"
        for name, data in (("Foo", b"upper"), ("foo", b"lower")):
            source.write_bytes(data)
            self.check_result(command("ntfscp", "-N", name, self.image, source,
                                      "/streams.bin"), 0)
        self.check_only(0)
        names = [stream for _, typ, stream in Image.attrs(Image(self.image).record(number))
                 if typ == 0x80]
        self.assertIn("Foo", names)
        self.assertIn("foo", names)

    def test_primary_boot_jump_is_recovered_from_backup(self):
        fixture = Image(self.image)
        fixture.write(0, bytes(3))
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", "-f", self.image), 1)
        self.assertEqual(fixture.read(0, 3), b"\xeb\x52\x90")
        self.check_only(0)

    def test_backup_boot_end_marker_is_repaired(self):
        fixture = Image(self.image)
        fixture.write(IMAGE_SIZE - 2, bytes(2))
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(fixture.read(IMAGE_SIZE - 2, 2), b"\x55\xaa")
        self.check_only(0)

    def test_primary_boot_end_marker_is_recovered(self):
        fixture = Image(self.image)
        fixture.write(510, bytes(2))
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", "-f", self.image), 1)
        self.assertEqual(fixture.read(510, 2), b"\x55\xaa")
        self.check_only(0)

    def test_primary_bad_checksum_uses_valid_backup(self):
        fixture = Image(self.image)
        backup = fixture.read(IMAGE_SIZE - fixture.sector_size,
                              fixture.sector_size)
        fixture.write(80, struct.pack("<I", 1))
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(fixture.read(80, 4), bytes(4))
        self.assertEqual(fixture.read(IMAGE_SIZE - fixture.sector_size,
                                      fixture.sector_size), backup)
        self.check_only(0)

    def test_both_bad_boot_checksums_are_left_for_review(self):
        fixture = Image(self.image)
        fixture.write(80, struct.pack("<I", 1))
        fixture.write(IMAGE_SIZE - fixture.sector_size + 80,
                      struct.pack("<I", 1))
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 4)
        self.assertEqual(fixture.read(80, 4), struct.pack("<I", 1))
        self.assertEqual(fixture.read(IMAGE_SIZE - fixture.sector_size + 80,
                                      4), struct.pack("<I", 1))
        self.check_only(4)

    def test_valid_nonzero_boot_checksum_needs_no_repair(self):
        fixture = Image(self.image)
        words = struct.unpack("<20I", fixture.read(0, 80))
        checksum = sum(words) & 0xffffffff
        self.assertNotEqual(checksum, 0)
        fixture.write(80, struct.pack("<I", checksum))
        self.check_only(0)
        self.check_result(command("ntfsck", "-a", self.image), 0)
        self.assertEqual(fixture.read(80, 4), struct.pack("<I", checksum))

    def test_zero_allocated_size_preserves_data(self):
        payload = bytes(range(256)) * 64
        fixture, number = self.add_file("payload.bin", payload)
        record = fixture.record(number)
        offset = fixture.attr(record)
        struct.pack_into("<Q", record, offset + 40, 0)
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        result = command("ntfscat", self.image, "/payload.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, payload)
        self.check_only(0)

    def test_empty_stream_stale_runs_are_removed(self):
        fixture, number = self.add_file("empty.bin", b"A" * 16384)
        record = fixture.record(number)
        offset = fixture.attr(record)
        struct.pack_into("<QQQ", record, offset + 40, 0, 0, 0)
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = fixture.record(number)
        self.assertEqual(record[fixture.attr(record) + 8], 0)
        result = command("ntfscat", self.image, "/empty.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, b"")
        self.check_only(0)

    def duplicate_fixture(self):
        payload = b"".join(bytes([value]) * 4096 for value in range(4))
        self.add_file("a.bin", payload)
        fixture, number = self.add_file("b.bin", b"B" * 8192)
        source = fixture.record(fixture.find("a.bin"))
        runs, _ = fixture.data_stream(source)
        require(len(runs) == 1 and runs[0][2] == 4,
                "expected one four-cluster source run")
        lcn = runs[0][1]
        record = fixture.record(number)
        offset = fixture.attr(record)
        pairs = b"\x21\x01" + struct.pack("<h", lcn) + b"\x11\x01\x02\x00"
        start = offset + u16(record, offset + 32)
        require(start + len(pairs) <= offset + u32(record, offset + 4),
                "fixture mapping pairs do not fit")
        record[start:start + len(pairs)] = pairs
        fixture.write_record(number, record)
        return fixture, number, payload, payload[:4096] + payload[8192:12288]

    def test_duplicate_clusters_preserve_data(self):
        _, _, original, duplicate = self.duplicate_fixture()
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        for name, data in (("a.bin", original), ("b.bin", duplicate)):
            result = command("ntfscat", "-f", self.image, "/" + name)
            self.check_result(result, 0)
            self.assertEqual(result.stdout, data)
        self.check_only(0)

    def test_duplicate_clusters_out_of_space_rolls_back(self):
        for free_clusters in (0, 1):
            with self.subTest(free_clusters=free_clusters):
                shutil.copyfile(self.pristine, self.image)
                fixture, number, original, duplicate = self.duplicate_fixture()
                record = fixture.record(number)
                bitmap = fixture.record(6)
                runs, size = fixture.data_stream(bitmap)
                old = fixture.read_stream(runs, 0, size)
                available = [i for i in range(4096, fixture.nr_clusters - 1)
                             if not old[i // 8] & (1 << (i % 8))]
                require(len(available) >= free_clusters, "no free fixture clusters")
                full = bytearray(b"\xff" * size)
                for lcn in available[:free_clusters]:
                    full[lcn // 8] &= ~(1 << (lcn % 8))
                fixture.write_stream(runs, 0, full)
                output = self.check_result(command("ntfsck", "-a", self.image), 4)
                self.assertIn("Failed to separate duplicated cluster runlists", output)
                self.assertEqual(fixture.record(number), record)
                self.assertEqual(fixture.read_stream(runs, 0, size), full)
                for name, data in (("a.bin", original), ("b.bin", duplicate)):
                    result = command("ntfscat", "-f", self.image, "/" + name)
                    self.check_result(result, 0)
                    self.assertEqual(result.stdout, data)

    def hibernated_fixture(self):
        fixture, _ = self.add_file("hiberfil.sys", b"hibr" + bytes(4092))
        # LSN is outside the update-sequence-protected sector tails.
        fixture.write(fixture.mirror_offset + fixture.record_size + 8,
                      struct.pack("<Q", 0x12345678))
        return fixture

    def test_hibernation_refusal_preserves_mirror(self):
        self.hibernated_fixture()
        for mode in ("-a", "-y", "-r"):
            with self.subTest(mode=mode):
                before = hashlib.sha256(self.image.read_bytes()).digest()
                output = self.check_result(command("ntfsck", mode, self.image), 8)
                self.assertIn("Windows is hibernated", output)
                self.assertEqual(hashlib.sha256(self.image.read_bytes()).digest(), before)
        self.check_only(4)

    def test_forced_hibernation_repair(self):
        self.hibernated_fixture()
        self.check_result(command("ntfsck", "-a", "-f", self.image), 1)
        result = command("ntfscat", self.image, "/hiberfil.sys")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, bytes(4096))
        self.check_only(0)

    def break_root_index_entry(self):
        fixture = Image(self.image)
        record = fixture.record(5)
        offset = fixture.attr(record, 0x90, "$I30")
        value = offset + u16(record, offset + 20)
        entry = value + 16 + u32(record, value + 16)
        struct.pack_into("<H", record, entry + 8, 0x3000)
        fixture.write_record(5, record)

    def test_hibernation_found_without_root_index(self):
        for hibernated in (True, False):
            with self.subTest(hibernated=hibernated):
                shutil.copyfile(self.pristine, self.image)
                if hibernated:
                    self.hibernated_fixture()
                else:
                    self.add_file("kept.bin", b"kept")
                self.break_root_index_entry()
                if hibernated:
                    before = hashlib.sha256(self.image.read_bytes()).digest()
                    output = self.check_result(command("ntfsck", "-a", self.image), 8)
                    self.assertIn("Windows is hibernated", output)
                    self.assertEqual(hashlib.sha256(self.image.read_bytes()).digest(), before)
                else:
                    self.check_result(command("ntfsck", "-a", self.image), 1)
                    self.check_only(0)
                    repaired = Image(self.image)
                    for number in range(12, 16):
                        self.assertNotIn(0x30, [typ for _, typ, _ in
                                                Image.attrs(repaired.record(number))])

    def test_unreadable_bootstrap_requires_force(self):
        fixture = Image(self.image)
        fixture.write(3, b"BADFS   ")
        before = hashlib.sha256(self.image.read_bytes()).digest()
        output = self.check_result(command("ntfsck", "-a", self.image), 8)
        self.assertIn("Cannot verify hibernation", output)
        self.assertEqual(hashlib.sha256(self.image.read_bytes()).digest(), before)
        self.check_result(command("ntfsck", "-a", "-f", self.image), 1)
        self.check_only(0)

    def test_run_crossing_volume_end_rechecks_clean(self):
        for following_run in (False, True):
            with self.subTest(following_run=following_run):
                shutil.copyfile(self.pristine, self.image)
                payload = bytes(range(256)) * 64
                fixture, number = self.add_file("tail.bin", payload)
                record = fixture.record(number)
                offset = fixture.attr(record)
                lcn = fixture.nr_clusters - 2
                pairs = b"\x21\x04" + struct.pack("<h", lcn)
                if following_run:
                    pairs += b"\x11\x01\xff"
                    struct.pack_into("<Q", record, offset + 24, 4)
                    struct.pack_into("<QQQ", record, offset + 40,
                                     20480, 20480, 20480)
                pairs += b"\x00"
                start = offset + u16(record, offset + 32)
                require(start + len(pairs) <= offset + u32(record, offset + 4),
                        "fixture mapping pairs do not fit")
                record[start:start + len(pairs)] = pairs
                fixture.write_record(number, record)
                fixture.write(lcn * fixture.cluster_size, payload[:8192])
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                record = fixture.record(number)
                offset = fixture.attr(record)
                self.assertEqual(u64(record, offset + 24), 1)
                self.assertEqual(struct.unpack_from("<QQQ", record, offset + 40),
                                 (8192, 8192, 8192))
                self.assertEqual(fixture.runs(record, offset), [(0, lcn, 2)])
                result = command("ntfscat", self.image, "/tail.bin")
                self.check_result(result, 0)
                self.assertEqual(result.stdout, payload[:8192])
                self.check_only(0)

    def test_run_outside_volume_rechecks_clean(self):
        fixture, number = self.add_file("outside.bin", b"A" * 16384)
        record = fixture.record(number)
        offset = fixture.attr(record)
        start = offset + u16(record, offset + 32)
        pairs = b"\x21\x04" + struct.pack("<h", fixture.nr_clusters + 8) + b"\x00"
        record[start:start + len(pairs)] = pairs
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        result = command("ntfscat", self.image, "/outside.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, b"")
        self.check_only(0)

    @staticmethod
    def mapping_pairs(runs):
        result = bytearray()
        previous = 0
        for _, lcn, count in runs:
            size = max(1, (count.bit_length() + 8) // 8)
            length = count.to_bytes(size, "little", signed=True)
            delta = b""
            if lcn >= 0:
                value = lcn - previous
                size = next(i for i in range(1, 9)
                            if -(1 << (8 * i - 1)) <= value < (1 << (8 * i - 1)))
                delta = value.to_bytes(size, "little", signed=True)
                previous = lcn
            result.append(len(length) | len(delta) << 4)
            result.extend(length + delta)
        result.append(0)
        return result

    @staticmethod
    def resize_fixture_attr(record, offset, length):
        old, used = u32(record, offset + 4), u32(record, 24)
        delta = length - old
        require(length % 8 == 0 and used + delta <= len(record),
                "fixture attribute resize does not fit")
        tail = record[offset + old:used]
        record[offset:used + max(delta, 0)] = bytes(used + max(delta, 0) - offset)
        record[offset + length:used + delta] = tail
        struct.pack_into("<I", record, 24, used + delta)

    def set_bitmap_clusters(self, fixture, clusters, used=True):
        runs, _ = fixture.data_stream(fixture.record(6))
        for lcn in clusters:
            offset = lcn // 8
            value = fixture.read_stream(runs, offset, 1)[0]
            mask = 1 << (lcn % 8)
            value = value | mask if used else value & ~mask
            fixture.write_stream(runs, offset, bytes([value]))

    def bitmap_cluster_used(self, fixture, lcn):
        runs, _ = fixture.data_stream(fixture.record(6))
        return bool(fixture.read_stream(runs, lcn // 8, 1)[0] & (1 << (lcn % 8)))

    def clear_mft_bitmap_bit(self, fixture, number):
        record = fixture.record(0)
        offset = fixture.attr(record, 0xb0)
        if record[offset + 8]:
            runs = fixture.runs(record, offset)
            value = fixture.read_stream(runs, number // 8, 1)[0]
            fixture.write_stream(runs, number // 8, bytes([value & ~(1 << (number % 8))]))
        else:
            value = offset + u16(record, offset + 20) + number // 8
            record[value] &= ~(1 << (number % 8))
            fixture.write_record(0, record)
            raw = fixture.read_stream(fixture.mft_runs, 0, fixture.record_size)
            fixture.write(fixture.mirror_offset, raw)

    def install_badclus(self, clusters, mark_bitmap=True):
        fixture = Image(self.image)
        record = fixture.record(8)
        offset = fixture.attr(record, 0x80, "$Bad")
        runs = []
        vcn = 0
        for lcn in sorted(clusters):
            if vcn < lcn:
                runs.append((vcn, -1, lcn - vcn))
            runs.append((lcn, lcn, 1))
            vcn = lcn + 1
        if vcn < fixture.nr_clusters:
            runs.append((vcn, -1, fixture.nr_clusters - vcn))
        pairs = self.mapping_pairs(runs)
        header = record[offset:offset + 72]
        length = (72 + len(pairs) + 7) & ~7
        self.resize_fixture_attr(record, offset, length)
        record[offset:offset + 72] = header
        struct.pack_into("<I", record, offset + 4, length)
        record[offset + 72:offset + 72 + len(pairs)] = pairs
        fixture.write_record(8, record)
        if mark_bitmap:
            self.set_bitmap_clusters(fixture, clusters)
        return fixture

    def remove_badclus_attr(self, fixture, name="$Bad"):
        record = fixture.record(8)
        offset = fixture.attr(record, 0x80, name)
        self.resize_fixture_attr(record, offset, 0)
        fixture.write_record(8, record)

    def assert_badclus(self, expected):
        fixture = Image(self.image)
        actual = set()
        extents = []
        for number in range(fixture.mft_size // fixture.record_size):
            record = fixture.record(number)
            if number != 8 and u64(record, 32) & ((1 << 48) - 1) != 8:
                continue
            if not u16(record, 22) & 1:
                continue
            for offset, typ, name in fixture.attrs(record):
                if (typ, name) != (0x80, "$Bad"):
                    continue
                self.assertEqual(record[offset + 8], 1)
                self.assertEqual(u16(record, offset + 12), 0)
                runs = fixture.runs(record, offset, allow_holes=True)
                if not u64(record, offset + 16):
                    size = fixture.nr_clusters * fixture.cluster_size
                    self.assertEqual(u64(record, offset + 40), size)
                    self.assertEqual(u64(record, offset + 48), size)
                    self.assertLessEqual(u64(record, offset + 56), size)
                # The parser starts each extent at VCN zero; adjust it here.
                start = u64(record, offset + 16)
                end = start + sum(count for _, _, count in runs)
                self.assertEqual(u64(record, offset + 24), end - 1)
                extents.append((start, end))
                for vcn, lcn, count in runs:
                    if lcn < 0:
                        continue
                    self.assertEqual(start + vcn, lcn)
                    actual.update(range(lcn, lcn + count))
        self.assertEqual(actual, set(expected))
        end = 0
        for start, stop in sorted(extents):
            self.assertEqual(start, end)
            end = stop
        self.assertEqual(end, fixture.nr_clusters)
        for lcn in expected:
            self.assertTrue(self.bitmap_cluster_used(fixture, lcn))

    def scan_bad(self, mode, clusters):
        fixture = Image(self.image)
        env = os.environ.copy()
        env["LC_ALL"] = "C"
        env["LD_PRELOAD"] = str(self.bad_sector_preload)
        env["NTFSCK_TEST_BAD_AT"] = ",".join(
            str(lcn * fixture.cluster_size + fixture.sector_size)
            for lcn in clusters)
        before = hashlib.sha256(self.image.read_bytes()).digest()
        result = subprocess.run(
            [str(BUILD_DIR / "src" / "ntfsck"), mode, "--scan-bad",
             str(self.image)], input=b"", stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, timeout=60, check=False)
        if mode == "-n":
            self.assertEqual(hashlib.sha256(self.image.read_bytes()).digest(),
                             before)
        return result

    def test_scan_bad_adds_unreadable_free_clusters(self):
        bad = [5000, 5001, 5003]
        fixture = Image(self.image)
        for lcn in bad:
            self.assertFalse(self.bitmap_cluster_used(fixture, lcn))
        output = self.check_result(self.scan_bad("-n", bad), 4)
        self.assertIn("3 free cluster(s) cannot be read", output)
        output = self.check_result(self.scan_bad("-a", bad), 1)
        self.assertIn("Verify every cluster", output)
        self.assert_badclus(bad)
        self.check_only(0)
        self.check_result(self.scan_bad("-n", bad), 0)

    def test_scan_bad_reports_unreadable_file_cluster(self):
        payload = bytes(range(256)) * 64
        fixture, number = self.add_file("payload.bin", payload)
        runs, _ = fixture.data_stream(fixture.record(number))
        lcn = runs[0][1] + 1
        output = self.check_result(self.scan_bad("-n", [lcn]), 4)
        self.assertIn("Inode %d: clusters %d-%d (attribute 0x80, vcn 1)"
                      % (number, lcn, lcn), output)
        output = self.check_result(self.scan_bad("-a", [lcn]), 4)
        self.assertIn("Inode %d: clusters %d-%d" % (number, lcn, lcn), output)
        self.assert_badclus([])
        fixture = Image(self.image)
        self.assertEqual(fixture.data_stream(fixture.record(number))[0], runs)
        self.assertEqual(fixture.read_stream(runs, 0, len(payload)), payload)
        self.check_only(0)

    def test_badclus_missing_bitmap_bit_is_restored(self):
        self.install_badclus([5000], mark_bitmap=False)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus([5000])
        self.check_only(0)

    def test_badclus_size_and_vcn_fields_are_repaired(self):
        for field, value in ((40, 0), (48, 4096), (56, 1 << 63), (24, 1), (16, 1)):
            with self.subTest(field=field):
                shutil.copyfile(self.pristine, self.image)
                fixture = self.install_badclus([5000, 5010])
                record = fixture.record(8)
                offset = fixture.attr(record, 0x80, "$Bad")
                struct.pack_into("<Q", record, offset + field, value)
                fixture.write_record(8, record)
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                self.assert_badclus([5000, 5010])
                self.check_only(0)

    def test_badclus_missing_stream_preserves_unclaimed_allocations(self):
        payload = bytes(range(256)) * 64
        self.add_file("payload.bin", payload)
        fixture = self.install_badclus([5000, 5010])
        self.remove_badclus_attr(fixture)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus([5000, 5010])
        result = command("ntfscat", self.image, "/payload.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, payload)
        self.check_only(0)

    def test_badclus_partial_mapping_preserves_bitmap_reservations(self):
        fixture = self.install_badclus([5000, 5010])
        record = fixture.record(8)
        offset = fixture.attr(record, 0x80, "$Bad")
        pos = offset + u16(record, offset + 32)
        # Keep the first hole and first bad-cluster run, then break the chain.
        for _ in range(2):
            sizes = record[pos]
            pos += 1 + (sizes & 15) + (sizes >> 4)
        record[pos] = 0xff
        fixture.write_record(8, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus([5000, 5010])
        self.check_only(0)

    def test_badclus_rebuild_can_span_extent_records(self):
        fixture = Image(self.image)
        clusters = list(range(5000, 5600, 2))
        self.set_bitmap_clusters(fixture, clusters)
        self.remove_badclus_attr(fixture)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus(clusters)
        self.check_only(0)

    def test_badclus_conflicting_file_is_relocated(self):
        payload = bytes(range(256)) * 64
        fixture, number = self.add_file("payload.bin", payload)
        runs, _ = fixture.data_stream(fixture.record(number))
        bad_lcn = runs[0][1]
        self.install_badclus([bad_lcn])
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus([bad_lcn])
        result = command("ntfscat", self.image, "/payload.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, payload)
        fixture = Image(self.image)
        runs, _ = fixture.data_stream(fixture.record(number))
        self.assertFalse(any(lcn <= bad_lcn < lcn + count for _, lcn, count in runs))
        self.check_only(0)

    def test_badclus_missing_unnamed_stream_is_recreated(self):
        fixture = self.install_badclus([5000])
        self.remove_badclus_attr(fixture, "")
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus([5000])
        self.check_only(0)

    def test_badclus_unreadable_record_preserves_bitmap(self):
        fixture = self.install_badclus([5000])
        fixture.write_stream(fixture.mft_runs, 8 * fixture.record_size,
                             bytes(fixture.record_size))
        output = self.check_result(command("ntfsck", "-a", self.image), 4)
        self.assertIn("$BadClus cannot be verified", output)
        self.assertTrue(self.bitmap_cluster_used(fixture, 5000))

    def test_badclus_resident_stream_is_rebuilt(self):
        fixture = self.install_badclus([5000])
        record = fixture.record(8)
        offset = fixture.attr(record, 0x80, "$Bad")
        instance = u16(record, offset + 14)
        self.resize_fixture_attr(record, offset, 40)
        struct.pack_into("<IIBBHHH", record, offset,
                         0x80, 40, 0, 4, 24, 0, instance)
        struct.pack_into("<IH", record, offset + 16, 0, 32)
        record[offset + 24:offset + 32] = "$Bad".encode("utf-16le")
        fixture.write_record(8, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus([5000])
        self.check_only(0)

    def test_badclus_nonidentity_mapping_preserves_both_clusters(self):
        fixture = self.install_badclus([5000])
        record = fixture.record(8)
        offset = fixture.attr(record, 0x80, "$Bad")
        pos = offset + u16(record, offset + 32)
        sizes = record[pos]
        pos += 1 + (sizes & 15) + (sizes >> 4)
        self.assertEqual(record[pos], 0x21)
        struct.pack_into("<h", record, pos + 2, 5001)
        fixture.write_record(8, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus([5000, 5001])
        self.check_only(0)

    def test_badclus_recovery_excludes_files_missing_mft_bitmap_bits(self):
        payload = bytes(range(256)) * 64
        _, number = self.add_file("payload.bin", payload)
        fixture = self.install_badclus([5000])
        self.remove_badclus_attr(fixture)
        self.clear_mft_bitmap_bit(fixture, number)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus([5000])
        result = command("ntfscat", self.image, "/payload.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, payload)
        self.check_only(0)

    def test_mft_bitmap_padding_is_cleared(self):
        fixture = Image(self.image)
        records = fixture.mft_size // fixture.record_size
        record = fixture.record(0)
        offset = fixture.attr(record, 0xb0)
        runs = fixture.runs(record, offset)
        size = u64(record, offset + 48)
        bitmap = bytearray(fixture.read_stream(runs, 0, size))
        self.assertLess(records, size * 8)
        for bit in range(records, size * 8):
            bitmap[bit // 8] |= 1 << (bit % 8)
        fixture.write_stream(runs, 0, bytes(bitmap))
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        bitmap = Image(self.image).read_stream(runs, 0, size)
        self.assertEqual([bit for bit in range(records, size * 8)
                          if bitmap[bit // 8] & (1 << (bit % 8))], [])
        self.check_only(0)

    def test_in_use_record_with_clear_mft_bitmap_bit_is_kept(self):
        payload = bytes(range(256)) * 64
        fixture, number = self.add_file("payload.bin", payload)
        runs, _ = fixture.data_stream(fixture.record(number))
        self.clear_mft_bitmap_bit(fixture, number)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        repaired = Image(self.image)
        self.assertTrue(self.mft_bitmap_used(repaired, number))
        for _, lcn, count in runs:
            for cluster in range(lcn, lcn + count):
                self.assertTrue(self.bitmap_cluster_used(repaired, cluster))
        result = command("ntfscat", self.image, "/payload.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, payload)
        self.check_only(0)

    def test_badclus_missing_mft_bitmap_bit_is_restored(self):
        fixture = self.install_badclus([5000])
        self.clear_mft_bitmap_bit(fixture, 8)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assert_badclus([5000])
        self.check_only(0)

    @staticmethod
    def secure_index(fixture, name):
        record = fixture.record(9)
        offset = fixture.attr(record, 0x90, name)
        header = offset + u16(record, offset + 20) + 16
        entry = header + u32(record, header)
        end = header + u32(record, header + 4)
        entries = []
        while entry < end and not u16(record, entry + 12) & 2:
            data = entry + u16(record, entry)
            entries.append((data, struct.unpack_from("<IIQI", record, data)))
            entry += u16(record, entry + 8)
        return record, entries

    def secure_values(self, name):
        return [values for _, values in self.secure_index(Image(self.image), name)[1]]

    def test_secure_missing_sii_is_rebuilt(self):
        expected = self.secure_values("$SII")
        self.assertEqual(len(expected), 2)
        fixture = Image(self.image)
        record = fixture.record(9)
        self.resize_fixture_attr(record, fixture.attr(record, 0x90, "$SII"), 0)
        fixture.write_record(9, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(self.secure_values("$SII"), expected)
        self.check_only(0)

    def test_secure_wrong_sii_is_rebuilt(self):
        expected = self.secure_values("$SII")
        fixture = Image(self.image)
        record, entries = self.secure_index(fixture, "$SII")
        struct.pack_into("<Q", record, entries[1][0] + 8, 0x1000)
        fixture.write_record(9, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(self.secure_values("$SII"), expected)
        self.check_only(0)

    def test_secure_missing_sdh_is_rebuilt(self):
        expected = self.secure_values("$SDH")
        fixture = Image(self.image)
        record = fixture.record(9)
        self.resize_fixture_attr(record, fixture.attr(record, 0x90, "$SDH"), 0)
        fixture.write_record(9, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(self.secure_values("$SDH"), expected)
        self.check_only(0)


    def plant_si_flags(self, fixture, number, flags):
        record = fixture.record(number)
        offset = fixture.attr(record, 0x10)
        field = offset + u16(record, offset + 20) + 32
        struct.pack_into("<I", record, field, flags)
        fixture.write_record(number, record)
        return field

    def test_data_encrypted_and_sparse_flags_follow_chkdsk(self):
        fixture, number = self.add_file("flags.bin", b"small")
        record = fixture.record(number)
        offset = fixture.attr(record)
        struct.pack_into("<H", record, offset + 12, 0xc000)
        fixture.write_record(number, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        self.assertEqual(u16(record, Image.attr(record) + 12), 0x8000)
        si = Image.attr(record, 0x10)
        self.assertTrue(u32(record, si + u16(record, si + 20) + 32) & 0x200)
        self.check_only(0)

    def test_index_root_not_named_i30_is_removed(self):
        fixture, number = self.add_file("stray.bin", b"data")
        record = fixture.record(number)
        used = u32(record, 24)
        end = used - 8
        instance = u16(record, 40)
        attr = bytearray(80)
        struct.pack_into("<IIBBHHH", attr, 0, 0x90, 80, 0, 1, 24, 0, instance)
        struct.pack_into("<IHBB", attr, 16, 48, 32, 0, 0)
        attr[24:26] = "$".encode("utf-16le")
        struct.pack_into("<IIIB", attr, 32, 0x30, 1, 4096, 1)
        struct.pack_into("<IIIB", attr, 48, 16, 32, 32, 0)
        struct.pack_into("<QHHI", attr, 64, 0, 16, 0, 2)
        record[end:end + 80] = attr
        struct.pack_into("<I", record, end + 80, 0xffffffff)
        struct.pack_into("<I", record, 24, used + 80)
        struct.pack_into("<H", record, 40, instance + 1)
        fixture.write_record(number, record)
        self.assertIn("index root not named $I30", self.check_only(4))
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        self.assertNotIn(0x90, [typ for _, typ, _ in Image(self.image).attrs(record)])
        self.check_only(0)

    def test_free_extend_record_is_recreated(self):
        fixture = Image(self.image)
        record = fixture.record(11)
        struct.pack_into("<H", record, 22, u16(record, 22) & ~1)
        fixture.write_record(11, record)
        self.assertIn("$Extend is missing", self.check_only(4))
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(11)
        self.assertEqual(u16(record, 22) & 3, 3)
        listing = self.check_result(command("ntfsls", "-a", "-p", "/$Extend", self.image), 0)
        for name in ("$ObjId", "$Quota", "$Reparse"):
            self.assertIn(name, listing)
        self.check_only(0)

    def test_documented_windows_si_flags_are_kept(self):
        # Windows sets documented attribute bits outside FILE_ATTR_VALID_FLAGS:
        # 0x120020 (ARCHIVE | NO_SCRUB_DATA | UNPINNED) was found on a real
        # volume, and 0x5b8020 adds INTEGRITY_STREAM, VIRTUAL, PINNED and
        # RECALL_ON_DATA_ACCESS.  They are not corruption: ntfsck must accept
        # and keep them.  The file stays readable unless it is a cloud-file
        # placeholder (RECALL_ON_DATA_ACCESS), whose data ntfscat refuses.
        payload = b"Windows attribute flags\r\n"
        for flags in (0x00120020, 0x005B8020):
            with self.subTest(flags=hex(flags)):
                shutil.copyfile(self.pristine, self.image)
                fixture, number = self.add_file("flags.txt", payload)
                field = self.plant_si_flags(fixture, number, flags)
                self.check_only(0)
                result = command("ntfscat", self.image, "/flags.txt")
                if flags & 0x00400000:
                    self.check_result(result, 1)
                    self.assertEqual(result.stdout, b"")
                else:
                    self.check_result(result, 0)
                    self.assertEqual(result.stdout, payload)
                self.check_result(command("ntfsck", "-a", self.image), 0)
                record = Image(self.image).record(number)
                self.assertEqual(u32(record, field), flags)

    def sparse_fixture(self):
        # A four-cluster file whose middle two clusters are a sparse hole,
        # as in a partly dehydrated cloud-file placeholder.
        cluster = Image(self.image).cluster_size
        fixture, number = self.add_file(
            "placeholder.bin", b"A" * cluster + b"B" * 2 * cluster + b"D" * cluster)
        record = fixture.record(number)
        offset = fixture.attr(record)
        runs = fixture.runs(record, offset)
        require(len(runs) == 1 and runs[0][2] == 4, "unexpected fixture runlist")
        lcn = runs[0][1]
        pairs = self.mapping_pairs([(0, lcn, 1), (1, -1, 2), (3, lcn + 3, 1)])
        header = record[offset:offset + 64]
        length = (72 + len(pairs) + 7) & ~7
        self.resize_fixture_attr(record, offset, length)
        record[offset:offset + 64] = header
        struct.pack_into("<I", record, offset + 4, length)
        struct.pack_into("<H", record, offset + 10, 72)
        struct.pack_into("<H", record, offset + 12, u16(record, offset + 12) | 0x8000)
        struct.pack_into("<H", record, offset + 32, 72)
        struct.pack_into("<Q", record, offset + 64, 2 * cluster)
        record[offset + 72:offset + 72 + len(pairs)] = pairs
        fixture.write_record(number, record)
        self.set_bitmap_clusters(fixture, (lcn + 1, lcn + 2), used=False)
        output = self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertNotIn("FILE_NAME size", output)
        self.check_only(0)
        fixture = Image(self.image)
        return fixture, number, b"A" * cluster + bytes(2 * cluster) + b"D" * cluster

    def test_sparse_fixture_is_valid(self):
        # Without RECALL_ON_DATA_ACCESS the sparse fixture is an ordinary
        # sparse file: clean, and its hole reads back as zeros.
        fixture, number, contents = self.sparse_fixture()
        self.plant_si_flags(fixture, number, 0x00000220)
        self.check_only(0)
        result = command("ntfscat", self.image, "/placeholder.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, contents)

    def test_dehydrated_placeholder_is_not_read(self):
        # A dehydrated range of a placeholder is a hole that reads as zeros,
        # so ntfscat must refuse the file instead of printing incomplete
        # contents.  ntfsck still accepts and keeps the flags.
        fixture, number, _ = self.sparse_fixture()
        field = self.plant_si_flags(fixture, number, 0x00500220)
        self.check_only(0)
        result = command("ntfscat", self.image, "/placeholder.bin")
        output = self.check_result(result, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn("RECALL_ON_DATA_ACCESS", output)
        self.check_result(command("ntfsck", "-a", self.image), 0)
        self.assertEqual(u32(Image(self.image).record(number), field), 0x00500220)

    @staticmethod
    def drop_attr(record, offset):
        length = u32(record, offset + 4)
        used = u32(record, 24)
        record[offset:used - length] = record[offset + length:used]
        record[used - length:used] = bytes(length)
        struct.pack_into("<I", record, 24, used - length)

    def volume_info(self, record):
        offset = Image.attr(record, 0x70)
        value = offset + u16(record, offset + 20)
        return record[value + 8], record[value + 9]

    def test_missing_volume_information_is_recreated(self):
        fixture = Image(self.image)
        record = fixture.record(3)
        self.drop_attr(record, fixture.attr(record, 0x70))
        fixture.write_both_records(3, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        repaired = Image(self.image)
        self.assertEqual(self.volume_info(repaired.record(3)), (3, 1))
        self.assertEqual(self.volume_info(repaired.mirror_record(3)), (3, 1))
        self.check_only(0)

    def test_missing_volume_information_with_other_mount_repair(self):
        def attrdef_flag(fixture):
            record = fixture.record(4)
            runs = fixture.runs(record, fixture.attr(record))
            table = bytearray(fixture.read_stream(runs, 0, 0xa00))
            table[0x8c] ^= 0x40
            fixture.write_stream(runs, 0, table)

        def upcase_a(fixture):
            record = fixture.record(10)
            runs = fixture.runs(record, fixture.attr(record))
            fixture.write_stream(runs, ord("a") * 2, struct.pack("<H", ord("a")))

        for name, damage in (("attrdef", attrdef_flag), ("upcase", upcase_a)):
            with self.subTest(damage=name):
                shutil.copyfile(self.pristine, self.image)
                fixture = Image(self.image)
                record = fixture.record(3)
                self.drop_attr(record, fixture.attr(record, 0x70))
                fixture.write_both_records(3, record)
                damage(fixture)
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                repaired = Image(self.image)
                self.assertEqual(self.volume_info(repaired.record(3)), (3, 1))
                self.assertEqual(self.volume_info(repaired.mirror_record(3)), (3, 1))
                self.check_only(0)

    def test_invalid_volume_version_is_repaired(self):
        fixture = Image(self.image)
        record = fixture.record(3)
        offset = fixture.attr(record, 0x70)
        value = offset + u16(record, offset + 20)
        record[value + 8:value + 10] = bytes((2, 7))
        fixture.write_both_records(3, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        repaired = Image(self.image)
        self.assertEqual(self.volume_info(repaired.record(3)), (3, 1))
        self.assertEqual(self.volume_info(repaired.mirror_record(3)), (3, 1))
        self.check_only(0)

    def upcase_table(self):
        return Image(self.pristine).stream(10)

    def write_upcase(self, table):
        fixture = Image(self.image)
        record = fixture.record(10)
        runs = fixture.runs(record, fixture.attr(record))
        fixture.write_stream(runs, 0, table)

    def test_missing_upcase_data_is_rebuilt(self):
        fixture = Image(self.image)
        record = fixture.record(10)
        self.drop_attr(record, fixture.attr(record))
        fixture.write_record(10, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(Image(self.image).stream(10), self.upcase_table())
        self.check_only(0)

    def test_unreadable_upcase_is_rebuilt(self):
        fixture = Image(self.image)
        record = fixture.record(10)
        offset = fixture.attr(record)
        pairs = offset + u16(record, offset + 32)
        record[pairs] = 0x0f
        fixture.write_record(10, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(Image(self.image).stream(10), self.upcase_table())
        self.check_only(0)

    def test_bad_upcase_content_is_rewritten(self):
        table = bytearray(self.upcase_table())
        self.assertEqual(u16(table, 0x101 * 2), 0x100)
        struct.pack_into("<H", table, 0x100 * 2, 0x101)
        self.write_upcase(table)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(Image(self.image).stream(10), self.upcase_table())
        self.check_only(0)

    def test_filled_upcase_block_is_rewritten(self):
        for fill in (b"\x00\x00", b"\xff\xff"):
            with self.subTest(fill=fill.hex()):
                shutil.copyfile(self.pristine, self.image)
                table = bytearray(self.upcase_table())
                table[0x5000 * 2:0x6000 * 2] = fill * 0x1000
                self.write_upcase(table)
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                self.assertEqual(Image(self.image).stream(10), self.upcase_table())
                self.check_only(0)

    def test_plausible_upcase_variant_is_kept(self):
        table = bytearray(self.upcase_table())
        struct.pack_into("<H", table, 0x101 * 2, 0x101)
        self.write_upcase(table)
        self.check_only(0)
        self.check_result(command("ntfsck", "-a", self.image), 0)
        self.assertEqual(Image(self.image).stream(10), bytes(table))

    def test_attrdef_bad_length_is_repaired(self):
        fixture = Image(self.image)
        record = fixture.record(4)
        offset = fixture.attr(record)
        size = u64(record, offset + 48)
        self.assertEqual(size, 0xa00)
        struct.pack_into("<QQ", record, offset + 48, size + 0x10, size + 0x10)
        fixture.write_record(4, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(Image(self.image).stream(4), Image(self.pristine).stream(4))
        self.check_only(0)

    def test_attrdef_bad_content_is_repaired(self):
        pristine = Image(self.pristine).stream(4)
        damages = {
            "short_max": lambda t: struct.pack_into("<q", t, 2 * 0xa0 + 0x98, 0x100),
            "name": lambda t: struct.pack_into("<H", t, 3 * 0xa0 + 2, ord("X")),
            "unknown_type": lambda t: struct.pack_into("<I", t, 13 * 0xa0 + 0x80, 0xf0),
            "no_terminator": lambda t: t.__setitem__(slice(15 * 0xa0, 16 * 0xa0),
                                                     t[14 * 0xa0:15 * 0xa0]),
        }
        for name, damage in damages.items():
            with self.subTest(damage=name):
                shutil.copyfile(self.pristine, self.image)
                table = bytearray(pristine)
                damage(table)
                if name == "no_terminator":
                    struct.pack_into("<I", table, 15 * 0xa0 + 0x80, 0x110)
                fixture = Image(self.image)
                record = fixture.record(4)
                fixture.write_stream(fixture.runs(record, fixture.attr(record)),
                                     0, table)
                self.check_only(4)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                self.assertEqual(Image(self.image).stream(4), pristine)
                self.check_only(0)

    def test_si_sparse_flag_without_sparse_stream_is_cleared(self):
        fixture, number = self.add_file("notsparse.bin", b"not sparse")
        field = self.plant_si_flags(fixture, number, 0x220)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual(u32(Image(self.image).record(number), field), 0x20)
        result = command("ntfscat", self.image, "/notsparse.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, b"not sparse")
        self.check_only(0)

    def test_undocumented_si_flag_is_repaired(self):
        # 0x200000 is not a documented attribute and lies between documented
        # ones: it is still reported, and -a clears that bit alone.
        fixture, number = self.add_file("flags.txt", b"undocumented flag\r\n")
        field = self.plant_si_flags(fixture, number, 0x00320020)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        record = Image(self.image).record(number)
        self.assertEqual(u32(record, field), 0x00120020)
        self.check_only(0)

    def free_clusters(self, fixture, count, start=4096):
        runs, size = fixture.data_stream(fixture.record(6))
        bitmap = fixture.read_stream(runs, 0, size)
        found = []
        for lcn in range(start, fixture.nr_clusters - 1):
            if bitmap[lcn // 8] & (1 << (lcn % 8)):
                found = []
                continue
            found.append(lcn)
            if len(found) == count:
                return found[0]
        raise AssertionError("no free fixture clusters")

    def boot_mirror_lcns(self, fixture):
        return [u64(fixture.read(pos, 512), 56) for pos in (0, IMAGE_SIZE - 512)]

    def copy_mirror_record(self, fixture, number, lcn):
        size = fixture.record_size
        raw = fixture.read_stream(fixture.mft_runs, number * size, size)
        fixture.write(lcn * fixture.cluster_size + number * size, raw)

    def set_mirror_runs(self, fixture, runs):
        record = fixture.record(1)
        offset = fixture.attr(record)
        pairs = self.mapping_pairs(runs)
        pairs_offset = u16(record, offset + 32)
        header = record[offset:offset + pairs_offset]
        self.resize_fixture_attr(record, offset,
                                 (pairs_offset + len(pairs) + 7) & ~7)
        record[offset:offset + pairs_offset] = header
        struct.pack_into("<I", record, offset + 4,
                         (pairs_offset + len(pairs) + 7) & ~7)
        clusters = sum(count for _, _, count in runs)
        struct.pack_into("<Q", record, offset + 24, clusters - 1)
        struct.pack_into("<Q", record, offset + 40, clusters * fixture.cluster_size)
        record[offset + pairs_offset:offset + pairs_offset + len(pairs)] = pairs
        fixture.write_record(1, record)

    def check_mirror_repaired(self, fixture, lcn):
        record = fixture.record(1)
        size = 4 * fixture.record_size
        clusters = size // fixture.cluster_size
        self.assertEqual(fixture.runs(record, fixture.attr(record)),
                         [(0, lcn, clusters)])
        self.assertEqual(self.boot_mirror_lcns(fixture), [lcn, lcn])
        self.assertEqual(fixture.read(lcn * fixture.cluster_size, size),
                         fixture.read_stream(fixture.mft_runs, 0, size))
        self.assertTrue(self.bitmap_cluster_used(fixture, lcn))

    def test_mftmirr_boot_lcn_mismatch(self):
        for case in ("boot", "moved"):
            with self.subTest(case=case):
                shutil.copyfile(self.pristine, self.image)
                fixture = Image(self.image)
                mirror = fixture.mirror_offset // fixture.cluster_size
                spare = self.free_clusters(fixture, 1)
                stale = fixture.read(spare * fixture.cluster_size, fixture.cluster_size)
                if case == "boot":
                    for pos in (0, IMAGE_SIZE - 512):
                        fixture.write(pos + 56, struct.pack("<Q", spare))
                    expected = mirror
                else:
                    fixture.write(spare * fixture.cluster_size,
                                  fixture.read(fixture.mirror_offset,
                                               fixture.cluster_size))
                    self.set_mirror_runs(fixture, [(0, spare, 1)])
                    self.copy_mirror_record(fixture, 1, spare)
                    self.set_bitmap_clusters(fixture, (spare,))
                    self.set_bitmap_clusters(fixture, (mirror,), used=False)
                    expected = spare
                output = self.check_only(4)
                self.assertIn("$MFTMirr location differs", output)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                fixture = Image(self.image)
                self.check_mirror_repaired(fixture, expected)
                if case == "boot":
                    self.assertEqual(fixture.read(spare * fixture.cluster_size,
                                                  fixture.cluster_size), stale)
                self.check_only(0)

    def test_bad_mftmirr_data_is_moved(self):
        for case in ("fragmented", "resident", "missing", "wiped"):
            with self.subTest(case=case):
                if case == "fragmented":
                    with self.image.open("wb") as stream:
                        stream.truncate(IMAGE_SIZE)
                    self.check_result(command("mkntfs", "-F", "-Q", "-c", "1024",
                                              self.image), 0)
                else:
                    shutil.copyfile(self.pristine, self.image)
                fixture = Image(self.image)
                cluster = fixture.cluster_size
                mirror = fixture.mirror_offset // cluster
                old = list(range(mirror, mirror + 4 * fixture.record_size // cluster))
                if case == "fragmented":
                    spare = self.free_clusters(fixture, 2)
                    fixture.write(spare * cluster,
                                  fixture.read(fixture.mirror_offset + 2 * cluster,
                                               2 * cluster))
                    self.set_mirror_runs(fixture, [(0, mirror, 2), (2, spare, 2)])
                    self.set_bitmap_clusters(fixture, (spare, spare + 1))
                    self.set_bitmap_clusters(fixture, old[2:], used=False)
                    old = [mirror, mirror + 1, spare, spare + 1]
                else:
                    record = fixture.record(1)
                    offset = fixture.attr(record)
                    instance = u16(record, offset + 14)
                    if case == "resident":
                        self.resize_fixture_attr(record, offset, 32)
                        struct.pack_into("<IIBBHHHIHBB", record, offset, 0x80, 32,
                                         0, 0, 0x18, 0, instance, 8, 0x18, 0, 0)
                    else:
                        self.resize_fixture_attr(record, offset, 0)
                    fixture.write_record(1, record)
                    self.set_bitmap_clusters(fixture, old, used=False)
                self.copy_mirror_record(fixture, 1, mirror)
                if case == "wiped":
                    fixture.write(mirror * cluster, bytes(4 * fixture.record_size))
                output = self.check_only(4)
                if case == "wiped":
                    self.assertIn("does not point to a usable mirror", output)
                else:
                    self.assertIn("$MFTMirr $DATA does not describe the mirror", output)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                fixture = Image(self.image)
                record = fixture.record(1)
                lcn = fixture.runs(record, fixture.attr(record))[0][1]
                self.check_mirror_repaired(fixture, lcn)
                if case == "wiped":
                    self.assertNotEqual(lcn, mirror)
                else:
                    self.assertEqual(lcn, mirror)
                for number in old:
                    if not lcn <= number < lcn + len(old):
                        self.assertFalse(self.bitmap_cluster_used(fixture, number))
                self.check_only(0)

    def test_mftmirr_run_on_user_file(self):
        contents = bytes(range(256)) * 32
        fixture, number = self.add_file("victim.bin", contents)
        record = fixture.record(number)
        victim = fixture.runs(record, fixture.attr(record))[0][1]
        mirror = fixture.mirror_offset // fixture.cluster_size
        self.set_mirror_runs(fixture, [(0, victim, 1)])
        self.copy_mirror_record(fixture, 1, mirror)
        output = self.check_only(4)
        self.assertIn("$MFTMirr $DATA does not describe the mirror", output)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        result = command("ntfscat", self.image, "/victim.bin")
        self.check_result(result, 0)
        self.assertEqual(result.stdout, contents)
        fixture = Image(self.image)
        self.check_mirror_repaired(fixture, mirror)
        record = fixture.record(number)
        self.assertEqual(fixture.runs(record, fixture.attr(record))[0][1], victim)
        self.check_only(0)

    def test_logfile_data_resident_or_missing(self):
        for case in ("resident", "missing"):
            with self.subTest(case=case):
                shutil.copyfile(self.pristine, self.image)
                fixture = Image(self.image)
                record = fixture.record(2)
                offset = fixture.attr(record)
                runs = fixture.runs(record, offset)
                size = u64(record, offset + 48)
                instance = u16(record, offset + 14)
                if case == "resident":
                    self.resize_fixture_attr(record, offset, 32)
                    struct.pack_into("<IIBBHHHIHBB", record, offset, 0x80, 32,
                                     0, 0, 0x18, 0, instance, 8, 0x18, 0, 0)
                else:
                    self.resize_fixture_attr(record, offset, 0)
                fixture.write_record(2, record)
                self.copy_mirror_record(fixture, 2,
                                        fixture.mirror_offset // fixture.cluster_size)
                self.set_bitmap_clusters(
                    fixture, [lcn + i for _, lcn, count in runs for i in range(count)],
                    used=False)
                output = self.check_only(4)
                self.assertIn("$LogFile $DATA is missing, resident", output)
                self.check_result(command("ntfsck", "-a", self.image), 1)
                fixture = Image(self.image)
                record = fixture.record(2)
                offset = fixture.attr(record)
                self.assertEqual(u64(record, offset + 48), size)
                self.assertEqual(fixture.read_stream(fixture.runs(record, offset), 0, size),
                                 b"\xff" * size)
                self.check_only(0)

    def test_small_logfile_is_resized(self):
        fixture = Image(self.image)
        record = fixture.record(2)
        offset = fixture.attr(record)
        size = u64(record, offset + 48)
        struct.pack_into("<QQ", record, offset + 48, 1 << 20, 1 << 20)
        fixture.write_record(2, record)
        self.copy_mirror_record(fixture, 2,
                                fixture.mirror_offset // fixture.cluster_size)
        output = self.check_only(4)
        self.assertIn("$LogFile is smaller than Windows requires", output)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        fixture = Image(self.image)
        record = fixture.record(2)
        offset = fixture.attr(record)
        self.assertEqual(u64(record, offset + 48), size)
        self.assertEqual(fixture.read_stream(fixture.runs(record, offset), 0, size),
                         b"\xff" * size)
        self.check_only(0)

    @staticmethod
    def sds_runs(fixture):
        record = fixture.record(9)
        return fixture.runs(record, fixture.attr(record, 0x80, "$SDS"))

    def test_secure_wrong_entry_offset(self):
        for case in ("backup", "descriptor", "backup-offset", "drop"):
            with self.subTest(case=case):
                shutil.copyfile(self.pristine, self.image)
                sii = self.secure_values("$SII")
                fixture = Image(self.image)
                runs = self.sds_runs(fixture)
                entry = fixture.read_stream(runs, 0x80, 0x7c)
                bad = bytearray(entry)
                struct.pack_into("<Q", bad, 8, 0x90)
                fixture.write_stream(runs, 0x80, bad)
                if case != "backup":
                    fixture.write_stream(runs, 0x40080, bad)
                    if case != "descriptor":
                        bad[0x7b] ^= 1
                        fixture.write_stream(runs, 0x80, bad)
                    if case == "drop":
                        fixture.write_stream(runs, 0x40080, bad)
                self.check_only(4)
                output = self.check_result(command("ntfsck", "-a", self.image), 1)
                self.assertIn("security_id 0x101 at offset 0x80 stores offset 0x90", output)
                fixture = Image(self.image)
                if case == "drop":
                    self.assertEqual(self.secure_values("$SII"), sii[:1])
                    self.assertEqual([v[1] for v in self.secure_values("$SDH")], [0x100])
                else:
                    self.assertEqual(self.secure_values("$SII"), sii)
                    for offset in (0x80, 0x40080):
                        self.assertEqual(fixture.read_stream(runs, offset, 0x7c), entry)
                self.check_only(0)

    def test_secure_duplicate_id_keeps_indexed_entry(self):
        sii = self.secure_values("$SII")
        sdh = self.secure_values("$SDH")
        fixture = Image(self.image)
        runs = self.sds_runs(fixture)
        for offset in (0x80, 0x40080):
            fixture.write_stream(runs, offset + 4, struct.pack("<I", 0x100))
        self.check_only(4)
        output = self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertIn("security_id 0x100 is used by 2 entries; keeping the one at offset 0x0",
                      output)
        self.assertEqual(self.secure_values("$SII"), sii[:1])
        self.assertEqual(self.secure_values("$SDH"), [v for v in sdh if v[1] == 0x100])
        self.check_only(0)

    def test_secure_missing_sds_is_recreated(self):
        fixture = Image(self.image)
        runs = self.sds_runs(fixture)
        default = fixture.read_stream(runs, 0, 0x400fc)
        record = fixture.record(9)
        self.resize_fixture_attr(record, fixture.attr(record, 0x80, "$SDS"), 0)
        fixture.write_record(9, record)
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        fixture = Image(self.image)
        record = fixture.record(9)
        offset = fixture.attr(record, 0x80, "$SDS")
        self.assertEqual(u64(record, offset + 48), 0x400fc)
        self.assertEqual(fixture.read_stream(fixture.runs(record, offset), 0, 0x400fc),
                         default)
        self.assertEqual([v[1] for v in self.secure_values("$SII")], [0x100, 0x101])
        self.check_only(0)

    def test_secure_missing_sds_fixes_undefined_ids(self):
        fixture, number = self.add_file("secid.bin", b"secid")
        value = self.plant_security_id(fixture, number, 0x102)
        record = fixture.record(9)
        self.resize_fixture_attr(record, fixture.attr(record, 0x80, "$SDS"), 0)
        offset = fixture.attr(record, 0x90, "$SII")
        header = offset + u16(record, offset + 20) + 16
        end = header + u32(record, header + 4) - 16
        entry = struct.pack("<HHIHHHHI", 0x14, 0x14, 0, 0x28, 4, 0, 0, 0x102)
        entry += struct.pack("<IIQI", 0x12345678, 0x102, 0x100, 0x7c)
        used = u32(record, 24)
        record[end:used + len(entry)] = entry + record[end:used]
        for field in (offset + 4, offset + 16, header + 4, header + 8, 24):
            struct.pack_into("<I", record, field, u32(record, field) + len(entry))
        fixture.write_record(9, record)
        self.assertEqual([v[1] for v in self.secure_values("$SII")], [0x100, 0x101, 0x102])
        self.check_only(4)
        self.check_result(command("ntfsck", "-a", self.image), 1)
        self.assertEqual([v[1] for v in self.secure_values("$SII")], [0x100, 0x101])
        self.assertIn(u32(Image(self.image).record(number), value + 52), (0x100, 0x101))
        self.check_only(0)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=BUILD_DIR)
    options, remaining = parser.parse_known_args()
    BUILD_DIR = options.build_dir.resolve()
    unittest.main(argv=[str(Path(__file__)), *remaining])
