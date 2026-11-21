# Lesson inbox

Each file here is one post-lab lesson. Create it with:

```bash
cd ~/.config/opencode/ctf-skills
python3 training/new_lesson.py \
  --skill ctf-web \
  --title "JWT header confusion" \
  --source "PortSwigger lab / 2026-11-20"
```

Fill the template from evidence, then promote the verified lesson into the
relevant skill. Keep drafts here; `training/lessons/` is not auto-loaded.

```bash
python3 training/new_lesson.py --list
```

A lesson is useful only if it states:

- the recognition cue;
- the prerequisites;
- one exact reproduction;
- how success was verified;
- when the technique does **not** apply.

Detailed challenge stories and flags belong in a writeup, not in `SKILL.md`.
