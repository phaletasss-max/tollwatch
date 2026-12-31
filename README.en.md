# TollWatch

**See who comes in and out of your computer, and what to do when something looks wrong.**

TollWatch is a SOC (security operations center) for a single PC. It watches connections, programs, files and logs, warns you about suspicious
activity and explains it in plain words. No administrator rights, servers or account needed. The interface and the detailed docs are in Spanish.

[Español](README.md) · [Usage guide (Spanish)](docs/USO.md) · [Reference (Spanish)](docs/REFERENCIA.md)

![The highway and neural network views, with sample data](docs/tollwatch.gif)

## Try it in a minute

With made-up data, monitoring nothing. You need [Python](https://www.python.org/downloads/) 3.9 or later:

```sh
git clone https://github.com/phaletasss-max/tollwatch.git
cd tollwatch
python3 -m pip install pyyaml
python3 tools/demo.py
```

On Windows, type `python` instead of `python3`. If Linux won't let you use `pip`, install `python3-yaml` with your package manager. Then open <http://127.0.0.1:3054>.

**To run it for real:** double-click `SOC.cmd` on Windows (with or without WSL), or run `sh soc.sh --abrir` on Linux, macOS, WSL or Termux.
By default it only watches and warns.

## What it does

| | |
|---|---|
| **Easy to read** | Every connection is a car going through a toll booth. Dangerous ones hit the barrier. There is a neural network view too |
| **Detects** | 218 original rules in Sigma format, mapped to MITRE ATT&CK. Reads Python scripts without running them |
| **Notifies** | A system notification, even with the page closed |
| **Shows where it came from** | Which program opened which, with what command, who signed it and who it talked to |
| **Responds** | Pause, terminate or quarantine one of your programs, after you confirm |
| **Asks an AI, if you want** | Claude, GPT or Gemini review the alerts, help you configure it and write reports, using your own API key |
| **Teaches** | Eight lessons with simulated attacks, for people who have never seen a SOC |

The AI analyst is a chat that explains alerts, suggests settings and writes downloadable security reports. It is off until you add a key, which stays on your
machine, outside the project folder. You can read the exact text before it is sent, and your username, machine name and local addresses are replaced
with generic names. It suggests actions and you apply them. In automatic mode it only adds notes, escalates and closes minor alerts. Pausing a program needs a
separate opt-in, and it never terminates or deletes anything on its own.

## What it doesn't do

- **It doesn't block connections or replace your antivirus.** Detecting is not stopping.
- **Without administrator rights it only sees your own user.**
- **It doesn't catch everything.** Measured by reading third-party attacks (Atomic Red Team), it recognizes 43% of the Windows ones and 36% of the Linux ones that
  don't need administrator rights. See the [evaluation](docs/EVALUACION.md) (Spanish).
- **It isn't for companies.** For many machines, look at Wazuh, Security Onion or Elastic Security.

Tested on Windows 11 with and without WSL, and on Kali; Alpine and Termux in containers. GitHub starts and tests it on Ubuntu, Windows and macOS on every change. Nobody has tested BSD or a real phone yet.

## Privacy

Everything stays on your machine. Only reverse DNS lookups, the threat lists you ask for and, if you turn the AI on, whatever it reviews go out.

## License

[MIT](LICENSE). Use it only on machines you own or are authorized to monitor. Built with help from Claude. Logos come from
[Simple Icons](https://simpleicons.org) (CC0); trademarks belong to their owners and imply no affiliation.
