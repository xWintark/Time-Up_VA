from UI.login import WindowLogin

from Services.logs import log_service


def main():
    log_service.debug("Aplicación iniciada")
    app = WindowLogin()
    app.run()

if __name__ == "__main__":
    main()
