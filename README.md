# APK Analyzer Pro

APK Analyzer Pro is a browser-based Android APK security review tool for bug bounty and mobile app testing workflows. It runs as a small Node.js web service and performs evidence-backed local APK scanning before showing findings.

Developed by [JOJIN JOHN](https://www.linkedin.com/in/jojin-john/).

## Features

- APK ZIP, DEX string, manifest, permission, endpoint, secret, native library, and signing metadata scan
- Evidence-backed findings with severity overrides and researcher notes
- SBOM/library fingerprinting for common Android SDKs
- APK diff mode for comparing two builds
- Decompiled workspace import and search for JADX/apktool output
- Frida starter scripts for authorized runtime testing
- Local tool status checks for jadx, apktool, zipalign, apksigner, adb, and frida
- Export JSON, TXT, Markdown, and printable PDF reports
- Optional AI endpoint failover for Groq, Cerebras, Mistral, and OpenRouter

## Local Start

```bash
npm start
```

Open:

```text
http://localhost:3000
```

## Environment Variables

Copy `.env.example` to `.env` for local use and fill only the providers you want:

```bash
GROQ_API_KEY=
CEREBRAS_API_KEY=
MISTRAL_API_KEY=
OPENROUTER_API_KEY=
MAX_APK_MB=300
```

Do not commit `.env`. It is already ignored by Git.

## Deploy Free On Render

This repo includes `render.yaml`, so Render can create a free Node web service from GitHub.

Recommended settings if creating manually:

- Service type: Web Service
- Runtime: Node
- Build command: `npm install`
- Start command: `npm start`
- Health check path: `/api/health`
- Instance type: Free

Add API keys in the Render dashboard as environment variables. Do not put real keys in the repository.

Free hosting is best for demos and smaller APKs. For very large APK files or private security work, run the app locally so APK data stays on your machine.

## Security Notes

- APK binaries are scanned by the Node server handling the upload.
- AI providers, when used, should receive only extracted scan summaries rather than raw APK files.
- Findings are conservative and evidence-backed; manual review with JADX/apktool and runtime testing is still required for exploit proof.
