# How to put this on GitHub

A step-by-step for publishing this repo, even if you've never pushed to GitHub before.
Do it from the folder that contains this file.

---

## 0. Before you push — two quick checks

- **Add the paper:** drop `paper.pdf` into [`paper/`](paper/) (see `paper/README.md`), so the 📄 link works.
- **Add the video link:** once the demo is on YouTube (next section), open `README.md` and replace
  `REPLACE_WITH_YOUTUBE_LINK` with your real link.

> `config.env` (your real lab IPs) is already in `.gitignore`, so it won't be uploaded — only
> `config.env.example` goes up. That's intentional.

## 1. The demo video → YouTube (not GitHub)

GitHub rejects files over 100 MB and isn't for video. So:
1. Upload the recording to **YouTube** — set it **Unlisted** (anyone with the link can watch,
   but it won't appear in search) if you don't want it fully public.
2. Copy the link and paste it into `README.md` where it says `REPLACE_WITH_YOUTUBE_LINK`.

*(Same idea for anything huge: link it, don't commit it.)*

## 2. Create the repository on GitHub

1. Go to **github.com → New repository** (the `+` top-right).
2. Name it, e.g. **`adaptive-ai-honeypots`**.
3. Choose **Public** (to share / for your CV) or **Private** (if you want to wait until the
   paper is published). You can flip this later in Settings.
4. **Do not** tick "Add a README / .gitignore / license" — this folder already has them.
5. Click **Create repository**. Leave that page open — it shows the URL you'll need.

## 3. Push the code

Install git if needed (`sudo apt install -y git`), then from inside this folder:

```bash
git init
git add .
git commit -m "Phase 2: adaptive & AI-driven honeypots — full 270-trial study"
git branch -M main
git remote add origin https://github.com/<your-username>/adaptive-ai-honeypots.git
git push -u origin main
```

Replace `<your-username>`. When it asks for a password, use a **Personal Access Token**, not your
GitHub password: **GitHub → Settings → Developer settings → Personal access tokens → Fine-grained
token → Generate**, give it `repo` access, and paste that as the password.

*(Prefer the GitHub CLI? `gh auth login` once, then `gh repo create adaptive-ai-honeypots --public --source=. --push`.)*

## 4. After it's up

- Open the repo page — the **README renders automatically** with the architecture diagram and the
  results figure, so it looks polished immediately.
- Edit the repo **About** box (right side): add a one-line description and topics like
  `honeypot`, `cyber-deception`, `llm`, `cowrie`, `security`.
- To update later: `git add . && git commit -m "..." && git push`.

## 5. What is and isn't in here (on purpose)

| Included | Not included (and why) |
|----------|------------------------|
| Code (honeypot + attacker + analysis) | Your real `config.env` — gitignored (keeps your IPs private) |
| Results: `summary.json`, `comparisons.csv`, `results_by_trial.csv` | The Notion export — it's a messy working notebook with old Phase-1 material; the `docs/` guides are the clean record |
| Raw logs in `data/raw/` (so results are reproducible) | The demo **video file** — host on YouTube, link in README |
| Figures, full docs, the paper | Large binaries of any kind |

## Checklist

- [ ] `paper.pdf` added to `paper/`
- [ ] Demo uploaded to YouTube, link pasted into `README.md`
- [ ] Repo created on GitHub (public or private chosen)
- [ ] `git push` done — README renders with figures
- [ ] About box + topics filled in
- [ ] Citation block in `README.md` checked
