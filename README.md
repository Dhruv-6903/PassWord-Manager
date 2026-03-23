# Password Strength Analyzer & Custom Wordlist Generator

A Python tool to **analyze password strength** and **generate attack-specific custom wordlists** from personal data.

---

## Features

- **Password strength analysis** using [zxcvbn](https://github.com/dwolfhub/zxcvbn-python) plus custom entropy/pattern detection
- **Pattern detection**: keyboard walks, sequential digits, repeated characters, year patterns
- **Custom wordlist generation** from user-supplied data (name, surname, date of birth, pet, city, company, keywords)
- **Leet-speak transformations** (`a→@/4`, `e→3`, `i→1/!`, `o→0`, `s→$`, `t→7`, …)
- **Year/number appending** (configurable year range, common suffixes like `!`, `123`, etc.)
- **Token combinations** (e.g. `AliceFluffy`, `Fluffy2023`, `@lice!`)
- **Export to `.txt`** format (compatible with Hashcat, John the Ripper, etc.)
- **CLI interface** via `argparse`
- **GUI interface** via `tkinter`

---

## Requirements

```
zxcvbn>=4.4.28
nltk>=3.8
```

Install with:

```bash
pip install -r requirements.txt
```

---

## Usage

### Command-Line Interface

#### Analyze a password

```bash
python password_strength_analyzer.py analyze -p "MyP@ss2023"
```

You can omit `-p` to be prompted securely (no echo):

```bash
python password_strength_analyzer.py analyze
```

#### Generate a wordlist (command-line arguments)

```bash
python password_strength_analyzer.py generate \
    --name Alice \
    --surname Smith \
    --pet Fluffy \
    --dob 1990-05-20 \
    --city London \
    --year-start 2015 \
    --year-end 2025 \
    -o alice_wordlist.txt
```

#### Generate a wordlist (interactive prompts)

```bash
python password_strength_analyzer.py generate --interactive -o wordlist.txt
```

#### Launch the GUI

```bash
python password_strength_analyzer.py --gui
```

---

### GUI Interface

The GUI provides two tabs:

| Tab | Description |
|-----|-------------|
| **Analyze Password** | Type a password and see live strength updates, crack-time estimates, and improvement tips |
| **Generate Wordlist** | Fill in personal data fields, choose a year range, and export the wordlist |

---

## Example Output

### Password Analysis (CLI)

```
==================================================
  PASSWORD STRENGTH ANALYSIS
==================================================
  Password  : ********
  Length    : 8 characters
  Entropy   : 52.4 bits
  Guesses   : 10^1.2
  Strength  : Very Weak (0/4)

  Estimated crack times:
    Online (throttled, 100/hr)              : 10 minutes
    Online (10/sec)                         : 2 seconds
    Offline slow hash (10k/sec)             : less than a second
    Offline fast hash (10B/sec)             : less than a second

  ⚠  Warning : This is similar to a commonly used password.
  💡 Suggestions:
      • Add another word or two. Uncommon words are better.
      • Predictable substitutions like '@' instead of 'a' don't help very much.
==================================================
```

### Wordlist Preview

```
@lice
@lice!
@lice2023
Alice
Alice!
Alice2020
Alice2021
AliceFluffy
AliceSmith
Fluffy@lice
fl00ffy
fluffy123
...
```

---

## Running Tests

```bash
python -m pytest test_password_analyzer.py -v
```

---

## Files

| File | Description |
|------|-------------|
| `password_strength_analyzer.py` | Main tool (analysis + wordlist generator + CLI + GUI) |
| `requirements.txt` | Python dependencies |
| `test_password_analyzer.py` | Unit tests |
