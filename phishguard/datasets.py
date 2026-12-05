"""Dataset validation, PhiUSIIL preprocessing & label mapping, class distribution, and metadata persistence."""
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from .features import parse_url

MAX_DATASET_ROWS = 5000
MIN_DATASET_ROWS = 40
MAX_UPLOAD_BYTES = 64 * 1024 * 1024  # 64 MB to accommodate PhiUSIIL CSVs

PHIUSIIL_SIGNATURE_COLS = {
    'urlsimilarityindex', 'tldlegitimateprob', 'urlcharprob',
    'charcontinuationrate', 'filename', 'ishttps', 'lineoflength'
}


def registrable_domain(host: str) -> str:
    """Approximate registrable domain (last 2 DNS labels) for domain-disjoint split & overlap checks."""
    parts = host.strip('.').split('.')
    if len(parts) >= 2 and not all(p.isdigit() for p in parts):
        return '.'.join(parts[-2:])
    return host


def detect_phiusiil_schema(fieldnames) -> bool:
    """Detect UCI PhiUSIIL Phishing URL Dataset (ID 967) where 1=Legitimate and 0=Phishing."""
    norm = {f.strip().lower() for f in (fieldnames or [])}
    return bool(norm.intersection(PHIUSIIL_SIGNATURE_COLS)) and 'url' in norm and 'label' in norm


def parse_binary_label(raw_lbl: str, invert_phiusiil: bool = False) -> int:
    """Normalize binary labels to PhishGraph standard: 0=Legitimate, 1=Phishing."""
    val = (raw_lbl or '').strip().lower()
    if val in ('0', '1'):
        lbl = int(val)
        return (1 - lbl) if invert_phiusiil else lbl
    if val in ('legitimate', 'benign', 'safe', 'good'):
        return 0
    if val in ('phishing', 'malicious', 'phish', 'bad'):
        return 1
    raise ValueError(f"Invalid label '{raw_lbl}'; expected 0/1 or Legitimate/Phishing.")


def parse_and_clean_dataset(lines, label_convention='auto'):
    """Parse CSV lines into deduplicated, validated (url -> (host, label)) rows with PhiUSIIL support."""
    if not lines:
        raise ValueError('Uploaded CSV file is completely empty.')

    reader = csv.DictReader(lines)
    raw_fields = reader.fieldnames or []
    fieldnames = [f.strip().lower() for f in raw_fields]
    if not {'url', 'label'}.issubset(set(fieldnames)):
        raise ValueError("CSV header must contain 'url' and 'label' columns (comma-separated).")

    is_phiusiil = (label_convention == 'phiusiil') or (
        label_convention == 'auto' and detect_phiusiil_schema(raw_fields)
    )

    valid_rows = {}
    errors = []
    seen_urls = {}

    for line_num, raw_row in enumerate(reader, 2):
        row = {k.strip().lower(): (v or '').strip() for k, v in raw_row.items() if k is not None}
        raw_url = row.get('url', '')
        raw_lbl = row.get('label', '')

        if not raw_url:
            errors.append({'line': line_num, 'error': 'Missing URL value'})
            continue
        try:
            lbl = parse_binary_label(raw_lbl, invert_phiusiil=is_phiusiil)
        except ValueError as e:
            errors.append({'line': line_num, 'error': str(e)})
            continue

        try:
            canonical, host = parse_url(raw_url)
        except Exception as e:
            errors.append({'line': line_num, 'error': f"Malformed URL syntax: {str(e)}"})
            continue

        if canonical in seen_urls and seen_urls[canonical] != lbl:
            raise ValueError(f"Conflicting labels detected on row {line_num} for URL '{canonical}'.")

        seen_urls[canonical] = lbl
        valid_rows[canonical] = (host, lbl)

    total_unique = len(valid_rows)
    subsampled_from = None
    if total_unique > MAX_DATASET_ROWS:
        half = MAX_DATASET_ROWS // 2
        c0 = sorted([(u, info) for u, info in valid_rows.items() if info[1] == 0])
        c1 = sorted([(u, info) for u, info in valid_rows.items() if info[1] == 1])
        take0 = min(len(c0), half)
        take1 = min(len(c1), MAX_DATASET_ROWS - take0)
        if take0 + take1 < MAX_DATASET_ROWS and len(c0) > take0:
            take0 = min(len(c0), MAX_DATASET_ROWS - take1)
        valid_rows = dict(c0[:take0] + c1[:take1])
        subsampled_from = total_unique

    if len(valid_rows) < MIN_DATASET_ROWS:
        raise ValueError(f"Dataset must have at least {MIN_DATASET_ROWS} unique valid URLs (found {len(valid_rows)}).")

    n_benign = sum(1 for _, l in valid_rows.values() if l == 0)
    n_phish = sum(1 for _, l in valid_rows.values() if l == 1)
    if n_benign == 0 or n_phish == 0:
        raise ValueError('Dataset must contain samples from both classes (0 = Legitimate, 1 = Phishing).')

    return {
        'valid_rows': valid_rows,
        'errors': errors,
        'is_phiusiil': is_phiusiil,
        'subsampled_from': subsampled_from,
    }


def validate_and_register_dataset(file_stream_or_path, filename, datasets_dir,
                                  source_note='User upload', label_convention='auto'):
    """
    Validate and preprocess a labeled CSV file (standard or PhiUSIIL format).
    Drops target-leakage columns, normalizes labels (0=Legitimate, 1=Phishing),
    and never makes network calls, DNS lookups, or fetches URLs.
    """
    datasets_dir = Path(datasets_dir)
    datasets_dir.mkdir(parents=True, exist_ok=True)

    if isinstance(file_stream_or_path, (str, Path)):
        content_bytes = Path(file_stream_or_path).read_bytes()
    elif isinstance(file_stream_or_path, (bytes, bytearray)):
        content_bytes = bytes(file_stream_or_path)
    else:
        content_bytes = file_stream_or_path.read()

    if len(content_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError('Dataset file exceeds maximum allowed size of 64 MB.')

    sha256 = hashlib.sha256(content_bytes).hexdigest()
    text = content_bytes.decode('utf-8-sig', errors='replace')
    lines = text.splitlines()

    parsed = parse_and_clean_dataset(lines, label_convention=label_convention)
    valid_rows = parsed['valid_rows']
    errors = parsed['errors']
    is_phiusiil = parsed['is_phiusiil']
    subsampled_from = parsed['subsampled_from']

    class_0_hosts = {h for _, (h, l) in valid_rows.items() if l == 0}
    class_1_hosts = {h for _, (h, l) in valid_rows.items() if l == 1}
    class_0_domains = {registrable_domain(h) for h in class_0_hosts}
    class_1_domains = {registrable_domain(h) for h in class_1_hosts}

    n_benign = sum(1 for _, l in valid_rows.values() if l == 0)
    n_phish = sum(1 for _, l in valid_rows.values() if l == 1)

    if len(class_0_hosts) < 3 or len(class_1_hosts) < 3:
        raise ValueError('Dataset must include at least 3 distinct hostnames per class for valid cross-validation.')

    overlap_hosts = sorted(list(class_0_hosts.intersection(class_1_hosts)))
    overlap_domains = sorted(list(class_0_domains.intersection(class_1_domains)))

    clean_stem = Path(filename).stem.replace(' ', '_').lower()
    dataset_id = f"{clean_stem}_{sha256[:8]}"
    save_csv_path = datasets_dir / f"{dataset_id}.csv"
    save_meta_path = datasets_dir / f"{dataset_id}.json"

    # Write clean normalized CSV (only url, label - strips PhiUSIIL leakage columns)
    with save_csv_path.open('w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['url', 'label'])
        for u, (_, lbl) in sorted(valid_rows.items()):
            writer.writerow([u, lbl])

    warnings_list = [
        'URLs were validated purely as text strings; no outbound HTTP, DNS, or socket calls were performed.',
        'Target-leakage columns (if any) were stripped; training uses deterministic URL features and domain-disjoint splits.',
    ]
    if is_phiusiil:
        warnings_list.append('PhiUSIIL schema detected: labels automatically inverted to PhishGraph convention (0=Legitimate, 1=Phishing).')
    if subsampled_from:
        warnings_list.append(f'Dataset deterministically subsampled from {subsampled_from} to {len(valid_rows)} URLs for O(N^2) RBF graph efficiency.')
    if overlap_domains:
        warnings_list.append(f'{len(overlap_domains)} registrable domain(s) appear in both classes; domain-disjoint holdout prevents leakage.')

    metadata = {
        'id': dataset_id,
        'filename': filename,
        'created_at': datetime.now(timezone.utc).isoformat(),
        'sha256': sha256,
        'size_bytes': len(content_bytes),
        'source_note': source_note,
        'schema_detected': 'phiusiil' if is_phiusiil else 'standard',
        'label_mapping': '0=Legitimate, 1=Phishing (inverted from PhiUSIIL 1=Legit, 0=Phish)' if is_phiusiil else '0=Legitimate, 1=Phishing',
        'total_rows_submitted': max(0, len(lines) - 1),
        'unique_valid_urls': len(valid_rows),
        'subsampled_from': subsampled_from,
        'validation_errors_count': len(errors),
        'validation_errors_sample': errors[:10],
        'class_distribution': {
            'benign_count': n_benign,
            'phishing_count': n_phish,
            'phishing_ratio': round(n_phish / len(valid_rows), 4)
        },
        'hosts_summary': {
            'unique_benign_hosts': len(class_0_hosts),
            'unique_phishing_hosts': len(class_1_hosts),
            'cross_class_host_overlap_count': len(overlap_hosts),
            'cross_class_domain_overlap_count': len(overlap_domains),
            'overlap_hosts_sample': overlap_hosts[:5]
        },
        'warnings': warnings_list
    }

    save_meta_path.write_text(json.dumps(metadata, indent=2), encoding='utf-8')
    return metadata


def list_datasets(datasets_dir, default_csv=None):
    datasets_dir = Path(datasets_dir)
    datasets_dir.mkdir(parents=True, exist_ok=True)
    items = []

    if default_csv and Path(default_csv).exists():
        p = Path(default_csv)
        n0, n1 = 0, 0
        try:
            with p.open(encoding='utf-8-sig', newline='') as f:
                for r in csv.DictReader(f):
                    lbl = (r.get('label') or r.get('LABEL') or '').strip()
                    if lbl == '0':
                        n0 += 1
                    elif lbl == '1':
                        n1 += 1
        except Exception:
            n0, n1 = 0, 0
        total = n0 + n1
        is_demo_name = 'demo' in p.name.lower()
        items.append({
            'id': 'demo_synthetic',
            'filename': p.name,
            'created_at': 'System default',
            'sha256': hashlib.sha256(p.read_bytes()).hexdigest(),
            'source_note': 'Active system URL dataset',
            'unique_valid_urls': total,
            'class_distribution': {
                'benign_count': n0,
                'phishing_count': n1,
                'phishing_ratio': round(n1 / total, 4) if total else 0.5
            },
            'is_synthetic': is_demo_name
        })

    for meta_file in sorted(datasets_dir.glob('*.json'), reverse=True):
        try:
            info = json.loads(meta_file.read_text(encoding='utf-8'))
            info['is_synthetic'] = False
            items.append(info)
        except Exception:
            continue
    return items
