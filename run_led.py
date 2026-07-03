import paramiko

c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
for host in ("192.168.1.93", "lotterypi.local"):
    try:
        c.connect(host, username="krish", password="<PI_PASSWORD>", timeout=12)
        break
    except OSError:
        continue
else:
    raise SystemExit("Pi not reachable — power on and retry")
sftp = c.open_sftp()
sftp.put("led_on.py", "/home/krish/led_on.py")
sftp.put("led-rotate.service", "/home/krish/led-rotate.service")
sftp.close()
cmds = [
    "echo <PI_PASSWORD> | sudo -S systemctl stop lottery-neo 2>/dev/null || true",
    "echo <PI_PASSWORD> | sudo -S cp /home/krish/led-rotate.service /etc/systemd/system/",
    "echo <PI_PASSWORD> | sudo -S systemctl daemon-reload",
    "echo <PI_PASSWORD> | sudo -S systemctl restart led-rotate",
    "echo <PI_PASSWORD> | sudo -S systemctl is-active led-rotate",
]
for cmd in cmds:
    _, stdout, stderr = c.exec_command(cmd, timeout=30)
    out = stdout.read().decode().strip()
    err = stderr.read().decode().strip()
    if out:
        print(out)
    if err and "password" not in err.lower():
        print(err)
c.close()
print("Rotating RGB service started")
