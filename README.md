# SEMBUNYI — Image Steganography

Hide secret messages inside PNG images by subtly altering pixel color channels.
No visible change — only the least significant bits carry the payload.

## Idea

Learn about steganography. Hide messages in plain sight. Useful for privacy
enthusiasts, educators, CTF players, curious tinkerers.

## Audience

- **CTF players** — encode/decode flags in images
- **Privacy enthusiasts** — exfiltrate messages discreetly
- **Educators** — demonstrate LSB steganography
- **Curious tinkerers** — understand how pixel-level encoding works

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Server | Node.js + Express (port 3112) |
| Rendering | Vanilla HTML / CSS / JS |
| Steganography | Canvas API — pixel-level LSB manipulation |
| Font | Share Tech Mono (Google Fonts) |
| Style | Mobile-first, spy aesthetic, no external CSS frameworks |

No external image processing libraries — pure JavaScript pixel-level
encode/decode.

## How to Run

```bash
cd /projects/sembunyi
npm install
npm start
```

Open http://localhost:3112

## Usage

### Encode
1. Upload a PNG image
2. Type a secret message
3. Click **ENCODE**
4. Download the encoded image

### Decode
1. Upload a PNG image (possibly encoded)
2. Click **DECODE**
3. Read the revealed message with typewriter animation

## How It Works

Each pixel has RGB channels. Each channel's least significant bit (LSB) is
modified to store one bit of the message. Three bits per pixel means a
1024×768 image can hold ~262,000 characters.

Message format: `[4-byte length header][message bytes][null terminator]`

## Mobile Notes

- First target: 375px (iPhone SE)
- Tablet: 768px breakpoint
- Desktop: 1280px+ breakpoint
- Touch targets >= 44×44px
- Canvas scales to viewport width via `max-width: 100%`
- Tested at 375×667 and 1280×800

## Files

```
/projects/sembunyi/
├── package.json
├── server.js
├── meta.json
├── README.md
└── public/
    ├── index.html
    ├── style.css
    └── script.js
```
