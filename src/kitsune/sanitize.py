from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import struct
from dataclasses import dataclass, field
from pathlib import Path

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",  # little-endian, microsegundos
    b"\xa1\xb2\xc3\xd4": ">",  # big-endian, microsegundos
    b"\x4d\x3c\xb2\xa1": "<",  # little-endian, nanosegundos
    b"\xa1\xb2\x3c\x4d": ">",  # big-endian, nanosegundos
}
_LINKTYPE_ETHERNET = 1
_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_ARP = 0x0806
_ETHERTYPE_VLAN_TAGS = {0x8100, 0x88A8}


def _derive_key(seed: bytes | str | None) -> bytes:
    """Deriva una clave de 32 bytes; si es None genera una aleatoria de sesión."""
    if seed is None:
        return secrets.token_bytes(32)
    raw = seed.encode("utf-8") if isinstance(seed, str) else seed
    return hashlib.sha256(raw).digest()


def _normalize_ipv4(addr: str | ipaddress.IPv4Address) -> ipaddress.IPv4Address:
    return addr if isinstance(addr, ipaddress.IPv4Address) else ipaddress.IPv4Address(addr)


def _normalize_mac(mac: str) -> str:
    cleaned = mac.strip().lower().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"Dirección MAC inválida: {mac!r}")
    bytes.fromhex("".join(parts))
    return ":".join(parts)


class PrefixPreservingIPv4Mapper:
    """Anonimizador IPv4 preservador de prefijos basado en HMAC-SHA256.

    Dos direcciones que comparten un prefijo de longitud k (0..32)
    producirán salidas que también comparten un prefijo de longitud k.
    """

    def __init__(self, seed: bytes | str | None = None) -> None:
        self._key = _derive_key(seed)
        self._cache: dict[int, int] = {}

    def _pad_bit(self, ip_int: int, prefix_len: int) -> int:
        if prefix_len == 0:
            prefix_bits = 0
        else:
            shift = 32 - prefix_len
            prefix_bits = (ip_int >> shift) << shift
        msg = prefix_len.to_bytes(1, "big") + prefix_bits.to_bytes(4, "big")
        digest = hmac.new(self._key, msg, hashlib.sha256).digest()
        return digest[0] & 1

    def map_ip(self, addr: str | ipaddress.IPv4Address) -> str:
        ip_obj = _normalize_ipv4(addr)
        ip_int = int(ip_obj)
        cached = self._cache.get(ip_int)
        if cached is not None:
            return str(ipaddress.IPv4Address(cached))

        flip_mask = 0
        for prefix_len in range(32):
            if self._pad_bit(ip_int, prefix_len):
                flip_mask |= 1 << (31 - prefix_len)

        mapped = ip_int ^ flip_mask
        self._cache[ip_int] = mapped
        return str(ipaddress.IPv4Address(mapped))

    @property
    def mapping_count(self) -> int:
        return len(self._cache)


class MacAddressMapper:
    """Anonimizador determinista de direcciones MAC (IEEE 802)."""

    def __init__(
        self,
        seed: bytes | str | None = None,
        *,
        preserve_oui: bool = True,
        preserve_broadcast: bool = True,
    ) -> None:
        self._key = _derive_key(seed)
        self._preserve_oui = preserve_oui
        self._preserve_broadcast = preserve_broadcast
        self._cache: dict[str, str] = {}

    def map_mac(self, mac: str) -> str:
        norm = _normalize_mac(mac)
        if self._preserve_broadcast and norm == "ff:ff:ff:ff:ff:ff":
            return norm

        cached = self._cache.get(norm)
        if cached is not None:
            return cached

        raw = bytearray(bytes.fromhex(norm.replace(":", "")))
        digest = hmac.new(self._key, norm.encode("ascii"), hashlib.sha256).digest()

        if self._preserve_oui:
            # Mantiene el OUI (bytes 0..2) y anonimiza el NIC (bytes 3..5)
            out = bytes(raw[:3]) + digest[:3]
        else:
            # Conserva los bits I/G (multicast) y U/L (local) del primer octeto
            first_byte = (digest[0] & 0xFC) | (raw[0] & 0x03)
            out = bytes([first_byte]) + digest[1:6]

        mapped = ":".join(f"{b:02x}" for b in out)
        self._cache[norm] = mapped
        return mapped

    @property
    def mapping_count(self) -> int:
        return len(self._cache)


def _ones_complement_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _adjust_checksum_bytes(old_cksum: int, old_bytes: bytes, new_bytes: bytes) -> int:
    """Ajuste incremental RFC 1624 para checksums TCP/UDP al reescribir IPs."""
    if len(old_bytes) != len(new_bytes) or len(old_bytes) % 2 != 0:
        raise ValueError("Los bloques IP deben tener la misma longitud par.")
    acc = (~old_cksum) & 0xFFFF
    for idx in range(0, len(old_bytes), 2):
        old_w = struct.unpack_from("!H", old_bytes, idx)[0]
        new_w = struct.unpack_from("!H", new_bytes, idx)[0]
        acc += (~old_w & 0xFFFF) + new_w
    while acc >> 16:
        acc = (acc & 0xFFFF) + (acc >> 16)
    return (~acc) & 0xFFFF


def _mac_bytes_to_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _mac_str_to_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", ""))


def _sanitize_ethernet_frame(
    frame: bytearray,
    ipv4_mapper: PrefixPreservingIPv4Mapper,
    mac_mapper: MacAddressMapper,
) -> tuple[bool, bool]:
    """Anonimiza una trama Ethernet II in-place. Devuelve (tocó_mac, tocó_ipv4)."""
    if len(frame) < 14:
        return False, False

    dst_mac = _mac_str_to_bytes(mac_mapper.map_mac(_mac_bytes_to_str(bytes(frame[0:6]))))
    src_mac = _mac_str_to_bytes(mac_mapper.map_mac(_mac_bytes_to_str(bytes(frame[6:12]))))
    frame[0:6] = dst_mac
    frame[6:12] = src_mac
    touched_mac = True
    touched_ip = False

    offset = 12
    ethertype = struct.unpack_from("!H", frame, offset)[0]
    offset += 2

    # Salta etiquetas VLAN 802.1Q / QinQ preservando VID y PCP
    while ethertype in _ETHERTYPE_VLAN_TAGS:
        if offset + 4 > len(frame):
            return touched_mac, touched_ip
        ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4

    if ethertype == _ETHERTYPE_IPV4 and offset + 20 <= len(frame):
        ver_ihl = frame[offset]
        version = ver_ihl >> 4
        ihl = (ver_ihl & 0x0F) * 4
        if version == 4 and ihl >= 20 and offset + ihl <= len(frame):
            old_src = bytes(frame[offset + 12 : offset + 16])
            old_dst = bytes(frame[offset + 16 : offset + 20])
            new_src = ipaddress.IPv4Address(ipv4_mapper.map_ip(ipaddress.IPv4Address(old_src))).packed
            new_dst = ipaddress.IPv4Address(ipv4_mapper.map_ip(ipaddress.IPv4Address(old_dst))).packed
            frame[offset + 12 : offset + 16] = new_src
            frame[offset + 16 : offset + 20] = new_dst
            touched_ip = True

            # Recalcular checksum de cabecera IPv4
            frame[offset + 10 : offset + 12] = b"\x00\x00"
            ip_cksum = _ones_complement_checksum(bytes(frame[offset : offset + ihl]))
            struct.pack_into("!H", frame, offset + 10, ip_cksum)

            # Ajuste incremental checksum L4 (TCP=6, UDP=17) si el segmento está completo
            proto = frame[offset + 9]
            l4_offset = offset + ihl
            old_pair = old_src + old_dst
            new_pair = new_src + new_dst
            if proto == 6 and l4_offset + 20 <= len(frame):
                ck_off = l4_offset + 16
                old_ck = struct.unpack_from("!H", frame, ck_off)[0]
                new_ck = _adjust_checksum_bytes(old_ck, old_pair, new_pair)
                struct.pack_into("!H", frame, ck_off, new_ck)
            elif proto == 17 and l4_offset + 8 <= len(frame):
                ck_off = l4_offset + 6
                old_ck = struct.unpack_from("!H", frame, ck_off)[0]
                if old_ck != 0:  # 0x0000 en UDP IPv4 significa sin checksum
                    new_ck = _adjust_checksum_bytes(old_ck, old_pair, new_pair)
                    struct.pack_into("!H", frame, ck_off, 0xFFFF if new_ck == 0 else new_ck)

    elif ethertype == _ETHERTYPE_ARP and offset + 28 <= len(frame):
        # ARP estándar Ethernet (htype=1) + IPv4 (ptype=0x0800), hlen=6, plen=4
        htype, ptype, hlen, plen = struct.unpack_from("!HHBB", frame, offset)
        if htype == 1 and ptype == _ETHERTYPE_IPV4 and hlen == 6 and plen == 4:
            sha = _mac_str_to_bytes(mac_mapper.map_mac(_mac_bytes_to_str(bytes(frame[offset + 8 : offset + 14]))))
            spa = ipaddress.IPv4Address(ipv4_mapper.map_ip(ipaddress.IPv4Address(bytes(frame[offset + 14 : offset + 18])))).packed
            tha_raw = bytes(frame[offset + 18 : offset + 24])
            tha = tha_raw if tha_raw == b"\x00" * 6 else _mac_str_to_bytes(mac_mapper.map_mac(_mac_bytes_to_str(tha_raw)))
            tpa = ipaddress.IPv4Address(ipv4_mapper.map_ip(ipaddress.IPv4Address(bytes(frame[offset + 24 : offset + 28])))).packed
            frame[offset + 8 : offset + 14] = sha
            frame[offset + 14 : offset + 18] = spa
            frame[offset + 18 : offset + 24] = tha
            frame[offset + 24 : offset + 28] = tpa
            touched_ip = True

    return touched_mac, touched_ip


@dataclass(slots=True)
class SanitizeStats:
    """Resumen auditable de una ejecución de anonimización."""

    packets_processed: int = 0
    unique_ipv4: int = 0
    unique_mac: int = 0
    input_sha256: str = ""
    output_sha256: str = ""
    ipv4_mapper: PrefixPreservingIPv4Mapper | None = field(default=None, repr=False)
    mac_mapper: MacAddressMapper | None = field(default=None, repr=False)


def sanitize_pcap(
    input_path: str | Path,
    output_path: str | Path,
    *,
    seed: bytes | str | None = None,
    preserve_oui: bool = True,
    keep_mappers: bool = False,
) -> SanitizeStats:
    """Anonimiza un archivo PCAP clásico (linktype Ethernet) en streaming."""
    src = Path(input_path)
    dst = Path(output_path)
    dst.parent.mkdir(parents=True, exist_ok=True)

    ipv4_mapper = PrefixPreservingIPv4Mapper(seed=seed)
    mac_mapper = MacAddressMapper(seed=seed, preserve_oui=preserve_oui)
    in_hasher = hashlib.sha256()
    out_hasher = hashlib.sha256()
    packets = 0

    with src.open("rb") as fin, dst.open("wb") as fout:
        global_hdr = fin.read(24)
        if len(global_hdr) < 24:
            raise ValueError(f"Cabecera PCAP truncada en {src}")
        magic = global_hdr[:4]
        if magic == b"\x0a\x0d\x0d\x0a":
            raise ValueError("Formato PCAPNG aún no soportado directamente; convierta a PCAP clásico.")
        endian = _PCAP_MAGICS.get(magic)
        if endian is None:
            raise ValueError(f"Magic number PCAP no reconocido: {magic.hex()}")

        linktype = struct.unpack_from(f"{endian}I", global_hdr, 20)[0]
        if linktype != _LINKTYPE_ETHERNET:
            raise ValueError(f"Solo se soporta linktype Ethernet (1); recibido: {linktype}")

        in_hasher.update(global_hdr)
        fout.write(global_hdr)
        out_hasher.update(global_hdr)

        pkt_hdr_fmt = f"{endian}IIII"
        while True:
            pkt_hdr = fin.read(16)
            if not pkt_hdr:
                break
            if len(pkt_hdr) < 16:
                raise ValueError(f"Cabecera de paquete truncada en {src}")
            _, _, incl_len, _ = struct.unpack(pkt_hdr_fmt, pkt_hdr)
            raw_pkt = fin.read(incl_len)
            if len(raw_pkt) < incl_len:
                raise ValueError(f"Datos de paquete truncados en {src}")

            in_hasher.update(pkt_hdr)
            in_hasher.update(raw_pkt)

            frame = bytearray(raw_pkt)
            _sanitize_ethernet_frame(frame, ipv4_mapper, mac_mapper)
            out_pkt = bytes(frame)

            fout.write(pkt_hdr)
            fout.write(out_pkt)
            out_hasher.update(pkt_hdr)
            out_hasher.update(out_pkt)
            packets += 1

    return SanitizeStats(
        packets_processed=packets,
        unique_ipv4=ipv4_mapper.mapping_count,
        unique_mac=mac_mapper.mapping_count,
        input_sha256=in_hasher.hexdigest(),
        output_sha256=out_hasher.hexdigest(),
        ipv4_mapper=ipv4_mapper if keep_mappers else None,
        mac_mapper=mac_mapper if keep_mappers else None,
    )