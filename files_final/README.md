# Multi-Client Reverse Shell with Web Dashboard

## Quick Start

### 1. Install dependencies
```
pip install flask psutil
```

### 2. Start the server (on your machine)
```
python server.py
```
This starts:
- Socket server on port 8888
- Web dashboard on http://localhost:5000

### 3. Edit client.py
Open client.py and change HOST to your server's IP:
```python
HOST = "192.168.x.x"   # your actual IP
```

### 4. Run the client (on another machine or terminal)
```
python client.py
```

### 5. Open Dashboard
Visit http://localhost:5000 in your browser.

---

## Commands you can send from the dashboard

| Command            | What it does                          |
|--------------------|---------------------------------------|
| `whoami`           | Shows current user                    |
| `ls` / `dir`       | Lists directory contents              |
| `cd <path>`        | Changes directory on client           |
| `sysinfo`          | Returns OS, CPU, RAM info             |
| `download file.txt`| Downloads file from client to server  |
| `ipconfig`/`ifconfig` | Shows network interfaces           |
| `quit`             | Disconnects the client                |

---

## Project Structure

```
network_project/
├── server.py          ← Multi-client server + Flask dashboard
├── client.py          ← Reverse shell client
├── requirements.txt   ← pip dependencies
├── received_files/    ← Files downloaded from clients
└── README.md
```
