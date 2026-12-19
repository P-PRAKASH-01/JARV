# Jarvis — Desktop Voice & System Assistant

A modular Python desktop assistant featuring:
- **Voice input & spoken output** (`pyttsx3` / Windows SAPI TTS + `SpeechRecognition` mic input, with seamless text fallback)
- **Safe folder organization** (`organize downloads`, `preview organize desktop`, `undo last organize`)
- **Pluggable Brain architecture** (`RuleBrain` today, ready to swap in Gemini, Ollama, or OpenAI later)

## Quick Start

Run immediately with zero extra packages (uses text input + Windows SAPI speech):

```powershell
python main.py
```

### Single-command mode (great for testing)

```powershell
python main.py --silent --once "preview organize downloads"
```

### Enable full voice input (optional packages)

```powershell
python -m pip install -r requirements.txt
python main.py --voice --wake-word jarvis
```

## Example Commands

- `organize downloads` — sorts files in `Downloads` into `Images`, `Documents`, `Videos`, `Audio`, `Archives`, `Code`, `Installers`, and `Others`
- `preview organize desktop` — dry-run preview without moving any files
- `organize C:\Users\Admin\Desktop\MyFolder` — organize a custom folder
- `undo last organize` — restores files from the most recent organize run
- `open downloads` / `open notepad` — opens folders or common Windows apps
- `what time is it` / `what is the date`
- `help` / `exit`

## Running Tests

```powershell
python -m unittest discover -s tests -v
```
