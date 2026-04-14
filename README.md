# Todo Reminder Website in C

This workspace contains a small C-based web app that runs locally and lets you:

- create an account
- sign in with an existing account
- add todo reminders with a date and time
- mark reminders complete or delete them
- keep data saved locally in flat files

## Build

Project structure now uses:

- `todo_server.c` (all C backend code)
- `index.html` (single HTML template file)
- `style.css` (single CSS file)

From this folder, compile with GCC:

```powershell
gcc todo_server.c -o todo_server.exe -lws2_32
```

## Run

```powershell
./todo_server.exe
```

Then open:

```text
http://localhost:8080/
```

## Data files

The app stores local data in these files next to the executable:

- `users.db`
- `todos.db`
- `sessions.db`

## Notes

- This is a local prototype, not production-auth hardened.
- Reminder items store a due date and due time, and overdue items are highlighted in the UI.
