# Security Through Obscurity — Playbook

## Vulnerability Description

**OWASP:** A02:2021 — Cryptographic Failures (obscurity as pseudo-security)
**CWE:** CWE-656 (Reliance on Security Through Obscurity)

Security through obscurity relies on hiding assets, data, or mechanisms rather than implementing proper security controls. Attackers can discover hidden data through steganography analysis, metadata inspection, source code review, hidden endpoint discovery, and blockchain/protocol-specific analysis.
---

## Types

| Type | Description | Indicators |
|------|-------------|------------|
| **Steganography** | Data hidden in image/audio/video files (LSB, metadata, appended bytes) | Unusually large images, comments in EXIF data, IDAT chunk anomalies |
| **Hidden Data in Assets** | Secrets embedded in images, CSS, JS bundles, or favicon files | Comments, hidden HTML elements, inline base64 blobs |
| **Metadata Exposure** | EXIF, XMP, or document metadata revealing sensitive info | GPS coordinates, author name, creation timestamps, software version |
| **Blockchain / NFT Gimmicks** | Weak smart contracts, token sale manipulation, NFT metadata flaws | Hardcoded mint limits, uncovered token URIs, predictable sale windows |
| **Privacy Policy Inspection** | Hidden clauses, encoded content, or data handling disclosures | Non-obvious data collection practices, encoded text in privacy documents |
| **Obfuscated Endpoints** | Hidden routes discovered through JS source analysis | Inline route definitions, hash-based routing, obfuscated path strings |
| **Encoded/Encrypted Data in Plain Sight** | Base64, ROT13, XOR, or simple cipher used in client-side data | Reversible encoding in JS bundles, HTML comments, data attributes |

---

## Detection

### Image Steganography

```bash
# 1. Check image file size vs dimensions (unusually large = possible hidden data)
python3 -c "
from PIL import Image
import os
img = Image.open('image.png')
size = os.path.getsize('image.png')
print(f'Dimensions: {img.size}')
print(f'File size: {size} bytes')
print(f'Expected: {img.size[0]*img.size[1]*3} bytes (RGB, no compression)')
# If actual >> expected, hidden data may be present
"

# 2. Check appended data after IEND (PNG)
python3 -c "
with open('image.png', 'rb') as f:
    data = f.read()
iend = data.rfind(b'IEND')
if iend >= 0:
    after = data[iend+4:]
    if after:
        print(f'Data after IEND chunk: {len(after)} bytes')
        print(after[:100])
"

# 3. Extract EXIF metadata
exiftool image.png
# Alternative with python
python3 -c "
from PIL import Image
from PIL.ExifTags import TAGS
img = Image.open('image.png')
exif = img.getexif()
for tag_id, value in exif.items():
    tag = TAGS.get(tag_id, tag_id)
    print(f'{tag}: {value}')
"

# 4. LSB steganography extraction (if suspected)
# steghide extract -sf image.png
# zsteg image.png
```

### Hidden Data in JavaScript

```bash
# 1. Download and search JS bundles for hidden strings
curl -s "https://target.com/main.js" | grep -oE '"[A-Za-z0-9+/=]{20,}"' | sort -u

# 2. Look for obfuscated route definitions
curl -s "https://target.com/main.js" | grep -oiE "(route|path|navigateTo|goTo|url|endpoint)[^;]*['\"][a-z0-9/_-]+" | head -20

# 3. Look for hidden HTML elements
curl -s "https://target.com/" | grep -iE '(hidden|display:none|visibility:hidden|type="hidden")' | head -10

# 4. Base64 decode hidden-looking strings
curl -s "https://target.com/" | grep -oE '"[A-Za-z0-9+/=]{10,}"' | while read s; do
  s=${s//\"/}
  echo "$s" | base64 -d 2>/dev/null && echo ""
done
```

### Blockchain / NFT Analysis

```bash
# 1. Inspect smart contract for vulnerabilities
# Check for: unprotected functions, hardcoded addresses, integer overflows
# Use etherscan or similar block explorer

# 2. Check token sale configuration
# Look for: sale cap, price, whitelist, time windows
curl -s "https://target.com/api/contract/config" | jq '.'

# 3. Check NFT metadata URIs — are minting URLs predictable?
curl -s "https://target.com/api/nft/1/metadata"
curl -s "https://target.com/api/nft/2/metadata"
```

### Metadata in Uploaded Content

```bash
# Download images from the application and check metadata
curl -s "https://target.com/assets/public/images/uploads/profile.jpg" > profile.jpg

# Extract all metadata
python3 -c "
from PIL import Image
from PIL.ExifTags import TAGS, GPSTAGS
img = Image.open('profile.jpg')
exif = img.getexif()
for tag_id, value in exif.items():
    tag = TAGS.get(tag_id, tag_id)
    print(f'{tag}: {value}')
"

# Particularly interesting: GPS coordinates
# If found, these can reveal the physical location where the photo was taken
```

---

## Tools

| Tool | Usage | Notes |
|------|-------|-------|
| **exiftool** | `exiftool -a image.jpg` | Full metadata extraction |
| **steghide** | `steghide extract -sf image.jpg` | JPEG/MP3 steganography |
| **zsteg** | `zsteg image.png` | PNG/BMP steganography |
| **binwalk** | `binwalk file.png` | Embedded file extraction |
| **strings** | `strings image.png | grep -iE "(secret|key|flag|password)"` | Quick hidden string search |
| **Python PIL** | Metadata extraction | Built-in tool |

---

## Safe Proof of Concept

```bash
# Safe: Show hidden metadata in uploaded images
# Download an image and extract its EXIF GPS coordinates
curl -s "https://target.com/assets/images/photo.jpg" > "$ENG_DIR/evidence/vuln-research/photo.jpg"
exiftool "$ENG_DIR/evidence/vuln-research/photo.jpg" 2>/dev/null | grep -iE "(GPS|Latitude|Longitude|Artist|Creator)" | head -10

# Safe: Show hidden data in JavaScript bundles
curl -s "https://target.com/main.js" | grep -c '"' && echo "strings found in main.js"

# Safe: Show encoded data without decoding sensitive content
curl -s "https://target.com/" | grep -oE '"[A-Za-z0-9+/=]{20,}"' | head -3
```

---

## Evidence

```
**Vulnerability:** Security Through Obscurity — Metadata Exposure
**URL:** https://target.com/assets/images/photo.jpg
**Type:** GPS Coordinates in Image EXIF Data

**Extracted Metadata:**
  GPS Latitude:  51.5074° N
  GPS Longitude: 0.1278° W
  GPS Position:  London, UK
  Creator:       Developer Name
  Software:      Adobe Photoshop 24.0

**Impact:** Physical location of developer/office revealed. Could aid social engineering.
**Remediation:** Strip metadata from all uploaded/user-visible images. Disable GPS tagging.
```

## Evidence to Save

- Tool output → `$ENG_DIR/evidence/exploitation/security-through-obscurity/<finding>.*`
- Screenshots (if applicable) → `$ENG_DIR/evidence/exploitation/screenshots/`
- Request/response pairs → `$ENG_DIR/evidence/exploitation/http/`

---

## Stop Conditions
- Generic baseline — see `skills/pentest/references/shared-safety.md` §Generic Stop Conditions (pause on unexpected behavior, scope breach, or WAF/IDS trip).

## Blocked Actions
- Generic baseline — see `SOUL.md` §Session Continuity & Boundaries — Prohibited (destructive DB ops, exfiltration beyond PoC, persistence, lateral movement all prohibited there).

## Remediation

| Measure | Description |
|---------|-------------|
| **Strip metadata** | Remove EXIF/XMP metadata from all uploaded images before serving |
| **No secrets in client code** | Never embed secrets, API keys, or hidden endpoints in client-side JS |
| **Proper security over obscurity** | Replace hidden endpoints, encoded strings with actual authentication/authorization |
| **Sanitize uploaded content** | Scan uploads for steganographic content, appended data, malware |
| **Metadata policy** | Enforce metadata removal in CI/CD for all build artifacts |

---
