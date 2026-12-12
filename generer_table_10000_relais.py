"""
Génération et validation déterministe de la table d'adressage pour les 10 000 relais cellulaires GSM/GPRS
(BTS-0001 à BTS-10000) dans l'architecture Tshingombe Tshitadi.
- Couvre exactement 10 000 relais répartis en 100 grappes (G00 à G99) de 100 relais chacune.
- Alloue 40 sous-réseaux /24 contigus (10.40.110.0/24 à 10.40.149.0/24) sur les VLAN 51 à 54 (250 hôtes/bloc).
- Encode chaque relais sur 14 bits (2^14 = 16 384 >= 10 000) et dans un registre 32 bits, avec empreinte SHA-256.
- Exporte la table complète en CSV (10 000 lignes) et un résumé JSON.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, asdict
import hashlib
import ipaddress
import json
from pathlib import Path
from typing import Dict, List, Set


@dataclass(frozen=True)
class RelaySectorRule:
    sector_code: str
    label: str
    start_idx: int          # Indice inclusif (1..10_000)
    end_idx: int            # Indice inclusif
    start_cluster: int      # Grappe début (0..99)
    end_cluster: int        # Grappe fin
    vlan_id: int            # VLAN associé (51..54)
    third_octet_start: int  # Troisième octet de départ dans 10.40.X.0/24
    third_octet_end: int    # Troisième octet de fin dans 10.40.X.0/24


SECTORS_10K: List[RelaySectorRule] = [
    RelaySectorRule(
        sector_code="SEC-01",
        label="Kinshasa Urbain & Péricentral (Grappes G00-G24)",
        start_idx=1,
        end_idx=2_500,
        start_cluster=0,
        end_cluster=24,
        vlan_id=51,
        third_octet_start=110,
        third_octet_end=119,
    ),
    RelaySectorRule(
        sector_code="SEC-02",
        label="Axes Routiers & Postes Mobiles SIM/APN (Grappes G25-G49)",
        start_idx=2_501,
        end_idx=5_000,
        start_cluster=25,
        end_cluster=49,
        vlan_id=52,
        third_octet_start=120,
        third_octet_end=129,
    ),
    RelaySectorRule(
        sector_code="SEC-03",
        label="Zones Périphériques & Couloirs (Grappes G50-G74)",
        start_idx=5_001,
        end_idx=7_500,
        start_cluster=50,
        end_cluster=74,
        vlan_id=53,
        third_octet_start=130,
        third_octet_end=139,
    ),
    RelaySectorRule(
        sector_code="SEC-04",
        label="Extensions Régionales & Sites Distants (Grappes G75-G99)",
        start_idx=7_501,
        end_idx=10_000,
        start_cluster=75,
        end_cluster=99,
        vlan_id=54,
        third_octet_start=140,
        third_octet_end=149,
    ),
]

GPRS_GATEWAY_IP = "10.40.50.10"
GPRS_TRANSPORT_VLAN = 50
HOSTS_PER_SUBNET = 250  # Hôtes .2 à .251 réservés aux relais (.1 = passerelle VLAN)


@dataclass(frozen=True)
class RelayRecord:
    relay_index: int
    bts_id: str
    subscriber_reserved_num: int
    sector_code: str
    cluster_id: str
    relay_in_cluster: str
    vlan_id: int
    subnet_cidr: str
    gateway_ip: str
    mgmt_ip: str
    gprs_gateway_ip: str
    bin_14bit: str
    bin_32bit: str
    hex_32bit: str
    sha256_tag: str


def build_relay_record(idx: int, sectors: List[RelaySectorRule] = SECTORS_10K) -> RelayRecord:
    if not (1 <= idx <= 10_000):
        raise ValueError(f"Indice relais hors plage [1..10_000] : {idx}")

    sector = next((s for s in sectors if s.start_idx <= idx <= s.end_idx), None)
    if sector is None:
        raise KeyError(f"Aucun secteur trouvé pour l'indice {idx}")

    zero_based = idx - 1
    cluster_num = zero_based // 100
    in_cluster_num = zero_based % 100

    # Offset local au secteur (0..2499), réparti sur 10 blocs /24 de 250 relais chacun
    local_offset = idx - sector.start_idx
    subnet_offset = local_offset // HOSTS_PER_SUBNET
    host_octet = (local_offset % HOSTS_PER_SUBNET) + 2  # .2 à .251
    third_octet = sector.third_octet_start + subnet_offset

    if third_octet > sector.third_octet_end:
        raise OverflowError(f"Dépassement de plage /24 pour le relais {idx}")

    subnet_cidr = f"10.40.{third_octet}.0/24"
    gateway_ip = f"10.40.{third_octet}.1"
    mgmt_ip = f"10.40.{third_octet}.{host_octet}"
    bts_id = f"BTS-{idx:05d}" if idx == 10_000 else f"BTS-{idx:04d}"
    reserved_sub_num = 990_000 + idx  # Plage réservée 990_001..1_000_000 du plan 1M

    digest_input = f"{bts_id}|{mgmt_ip}|VLAN{sector.vlan_id}".encode("utf-8")
    sha256_tag = hashlib.sha256(digest_input).hexdigest()[:10].upper()

    return RelayRecord(
        relay_index=idx,
        bts_id=bts_id,
        subscriber_reserved_num=reserved_sub_num,
        sector_code=sector.sector_code,
        cluster_id=f"G{cluster_num:02d}",
        relay_in_cluster=f"R{in_cluster_num:02d}",
        vlan_id=sector.vlan_id,
        subnet_cidr=subnet_cidr,
        gateway_ip=gateway_ip,
        mgmt_ip=mgmt_ip,
        gprs_gateway_ip=GPRS_GATEWAY_IP,
        bin_14bit=f"{idx:014b}",
        bin_32bit=f"{idx:032b}",
        hex_32bit=f"0x{idx:08X}",
        sha256_tag=sha256_tag,
    )


def generate_and_validate_10k_relays(output_dir: Path) -> Dict[str, object]:
    output_dir.mkdir(parents=True, exist_ok=True)
    records: List[RelayRecord] = [build_relay_record(i) for i in range(1, 10_001)]

    seen_ids: Set[str] = set()
    seen_ips: Set[str] = set()
    seen_bins: Set[str] = set()
    subnets_used: Set[str] = set()
    vlans_used: Set[int] = set()

    for rec in records:
        if rec.bts_id in seen_ids:
            raise AssertionError(f"Doublon BTS ID détecté : {rec.bts_id}")
        if rec.mgmt_ip in seen_ips:
            raise AssertionError(f"Collision d'adresse IP détectée : {rec.mgmt_ip}")
        if rec.bin_14bit in seen_bins:
            raise AssertionError(f"Doublon binaire 14 bits détecté : {rec.bin_14bit}")

        ip_obj = ipaddress.IPv4Address(rec.mgmt_ip)
        net_obj = ipaddress.IPv4Network(rec.subnet_cidr)
        if ip_obj not in net_obj or ip_obj == net_obj.network_address or ip_obj == net_obj.broadcast_address:
            raise AssertionError(f"IP invalide {rec.mgmt_ip} pour le sous-réseau {rec.subnet_cidr}")
        if rec.mgmt_ip == rec.gateway_ip:
            raise AssertionError(f"Collision avec la passerelle {rec.gateway_ip}")

        seen_ids.add(rec.bts_id)
        seen_ips.add(rec.mgmt_ip)
        seen_bins.add(rec.bin_14bit)
        subnets_used.add(rec.subnet_cidr)
        vlans_used.add(rec.vlan_id)

    assert len(records) == 10_000, "Le nombre total de relais doit être exactement 10 000."
    assert len(seen_ips) == 10_000, "Chaque relais doit posséder une adresse IP unique."
    assert len(subnets_used) == 40, f"Attendu 40 blocs /24, obtenu {len(subnets_used)}."

    csv_path = output_dir / "table_10000_relais_gsm_gprs.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(asdict(records[0]).keys()))
        writer.writeheader()
        for rec in records:
            writer.writerow(asdict(rec))

    summary = {
        "projet": "Tshingombe Tshitadi — Réseau Cellulaire GSM/GPRS & Central Télécom (1M)",
        "total_relais_generes": len(records),
        "grappes": "100 grappes (G00..G99) x 100 relais (R00..R99)",
        "encodage_binaire_bits": 14,
        "capacite_14_bits": 2**14,
        "blocs_slash_24_utilises": len(subnets_used),
        "plage_ip_supervision": "10.40.110.0/24 .. 10.40.149.0/24",
        "vlans_supervision": sorted(vlans_used),
        "vlan_transport_gprs": GPRS_TRANSPORT_VLAN,
        "passerelle_gprs_coeur": GPRS_GATEWAY_IP,
        "validation_unicite_ip": "OK (0 collision sur 10 000 adresses)",
        "echantillons": [
            asdict(records[0]),
            asdict(records[99]),
            asdict(records[2_499]),
            asdict(records[2_500]),
            asdict(records[4_999]),
            asdict(records[7_499]),
            asdict(records[9_999]),
        ],
    }

    json_path = output_dir / "resume_10000_relais_gsm_gprs.json"
    json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


if __name__ == "__main__":
    res = generate_and_validate_10k_relays(Path("./out_10k_relais"))
    print(f"Relais générés et validés : {res['total_relais_generes']}")
    print(f"Blocs /24 utilisés : {res['blocs_slash_24_utilises']} | VLANs : {res['vlans_supervision']}")
    print(f"Validation : {res['validation_unicite_ip']}\n")
    for sample in res["echantillons"]:
        print(
            f"{sample['bts_id']} | Grappe={sample['cluster_id']}-{sample['relay_in_cluster']} | "
            f"VLAN={sample['vlan_id']} | IP={sample['mgmt_ip']} ({sample['subnet_cidr']}) | "
            f"14b={sample['bin_14bit']} | Réservé1M={sample['subscriber_reserved_num']} | Tag={sample['sha256_tag']}"
        )
