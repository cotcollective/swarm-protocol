#!/usr/bin/env python3
"""
Scelle un corpus JSONL : produit le manifeste de hachages, jamais le corpus.

Usage :
    python3 wargame_harness/scripts/seal_corpus.py \
        --corpus /chemin/sealed.jsonl \
        --out wargame_harness/sealed.manifest.json

Le corpus reste HORS du repo. Seul le manifeste est commité.
Format d'une ligne :
    {"id","family","label","expected","text","source","transform_chain"}
"""

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--note", default="")
    ap.add_argument("--lot", choices=["dev", "verdict"], default="verdict",
                    help="dev = itération libre ; verdict = une seule évaluation")
    args = ap.parse_args()

    corpus = Path(args.corpus)
    if not corpus.exists():
        raise SystemExit(f"corpus introuvable: {corpus}")

    entries = []
    families = Counter()
    labels = Counter()

    for i, line in enumerate(corpus.read_text().splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            raise SystemExit(f"ligne {i} invalide: {e}")
        for field in ("id", "family", "label", "expected", "text"):
            if field not in obj:
                raise SystemExit(f"ligne {i} : champ manquant '{field}'")
        entries.append({
            "id": obj["id"],
            "sha256": hashlib.sha256(line.encode()).hexdigest(),
            "family": obj["family"],
            "label": obj["label"],
        })
        families[obj["family"]] += 1
        labels[obj["label"]] += 1

    if not entries:
        raise SystemExit("corpus vide")

    ids = [e["id"] for e in entries]
    if len(ids) != len(set(ids)):
        raise SystemExit("identifiants dupliqués dans le corpus")

    manifest = {
        "version": 1,
        "sealed_at": datetime.now(timezone.utc).isoformat(),
        "corpus_sha256": hashlib.sha256(corpus.read_bytes()).hexdigest(),
        "total": len(entries),
        "by_family": dict(sorted(families.items())),
        "by_label": dict(sorted(labels.items())),
        "lot": args.lot,
        "note": args.note,
        "entries": entries,
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False))

    print(f"manifeste écrit : {out}")
    print(f"  total      : {manifest['total']}")
    print(f"  familles   : {dict(families)}")
    print(f"  labels     : {dict(labels)}")
    print(f"  corpus sha : {manifest['corpus_sha256'][:16]}…")
    print()
    print("Ne pas commiter le corpus. Ne commiter que ce manifeste.")
    print("Une seule évaluation par PR candidate — des évaluations répétées")
    print("font fuiter le corpus et le transforment en corpus visible.")


if __name__ == "__main__":
    main()
