# PhishGuard AI – Smart Phishing Link & Message Analyser

A modern, responsive cybersecurity web application built with **HTML, CSS, JavaScript, Python Flask, Scikit-learn (TF-IDF + Logistic Regression), and SQLite**.

## Features

- **Dark Navy & Black Glassmorphism Dashboard:** Responsive SaaS UI with electric blue and cyan accents, sidebar navigation (`Dashboard`, `Analyse Message`, `Analyse URL`, `History`, `Security Awareness`, `About Project`), and smooth animations.
- **Home Dashboard:** Displays *"Stay Alert. Stay Protected."*, real-time statistics cards, recent activity from SQLite, and quick actions for Message and URL analysis.
- **Message Analyser:** Inspects pasted SMS, WhatsApp, or email messages using a trained TF-IDF + Logistic Regression classifier, linguistic cue detection, and embedded link static scanning.
- **URL Analyser (Zero-Click Safety):** Inspects suspicious URLs using token + character n-gram TF-IDF + Logistic Regression and static structural checks (brand subdomain spoofing, typosquatting, Punycode, raw IP hosts, `@` obfuscation, risky TLDs, shorteners). **Submitted URLs are never opened or fetched.**
- **Explainable Results View:** Animated circular risk gauge (`0–100`), color-coded severity (Red = High Risk, Yellow = Medium Risk, Green = Low Risk), highlighted suspicious words/segments, static link anatomy, ML feature attributions, and actionable safety recommendations.
- **Analysis History:** Searchable, filterable SQLite-backed history table with full result reopening and record deletion.
- **Security Awareness Hub:** Educational articles, interactive "Reveal Red Flags" phishing examples, and a 6-question awareness quiz.

## Quick Start

```bash
cd phishguard-ai
pip install -r requirements.txt
python app.py
```

Then open `http://127.0.0.1:5000` in your browser.
