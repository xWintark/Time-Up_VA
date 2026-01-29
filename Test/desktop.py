import subprocess as ss
import os
import time

script_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
testing_dir = os.path.dirname(os.path.abspath(__file__))

auto_login_a1 = os.path.join(testing_dir, "auto_login_a1.py")
auto_login_a2 = os.path.join(testing_dir, "auto_login_a2.py")

a1_content = '''import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from UI.login import WindowLogin


def auto_login():
    app = WindowLogin()
    
    def fill_credentials():
        app.username_entry.insert(0, "A1")
        app.password_entry.insert(0, "123456A#A#A#")
        app.root.after(500, app.login)
    
    app.root.after(100, fill_credentials)
    app.run()

if __name__ == "__main__":
    auto_login()
'''

a2_content = '''import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from UI.login import WindowLogin


def auto_login():
    app = WindowLogin()

    def fill_credentials():
        app.username_entry.insert(0, "A2")
        app.password_entry.insert(0, "123456A#A#A#")
        app.root.after(500, app.login)
    
    app.root.after(100, fill_credentials)
    app.run()

if __name__ == "__main__":
    auto_login()
'''

with open(auto_login_a1, 'w', encoding='utf-8') as f:
    f.write(a1_content)

with open(auto_login_a2, 'w', encoding='utf-8') as f:
    f.write(a2_content)

venv_activate = os.path.join(script_dir, '.venv', 'Scripts', 'Activate.ps1')
python_exe = os.path.join(script_dir, '.venv', 'Scripts', 'python.exe')

python_command_a1 = f'& "{venv_activate}"; & "{python_exe}" "{auto_login_a1}"'
python_command_a2 = f'& "{venv_activate}"; & "{python_exe}" "{auto_login_a2}"'

time.sleep(0.5)

print("Abriendo primera terminal (Usuario: A1)...")
ss.Popen(['start', 'powershell', '-NoExit', '-Command', python_command_a1], shell=True)

time.sleep(0.5)

print("Abriendo segunda terminal (Usuario: A2)...")
ss.Popen(['start', 'powershell', '-NoExit', '-Command', python_command_a2], shell=True)

print("\nPrueba de escritorio")


