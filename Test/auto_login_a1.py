import sys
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
