"""
Archivo que maneja el servicio de logs en local.
"""

import os
from pathlib import Path

import logging
from logging.handlers import RotatingFileHandler


class ServiceLogs:
    def __init__(self, logs_dir="logs_local", name="Time-Up", 
                 max_bytes=5*1024*1024, backup_count=2):
        self.log_dir = logs_dir
        self.app_name = name
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        
        Path(logs_dir).mkdir(parents=True, exist_ok=True)
        self.runLogs = logging.getLogger(name)
        self.runLogs.setLevel(logging.DEBUG)

        if not self.runLogs.handlers:
            self._setup_handlers()
    
    def _setup_handlers(self):
        estructure = logging.Formatter(
            '%(asctime)s - %(name)s - [%(levelname)s] - %(funcName)s:%(lineno)d - %(msg)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        general_log_path = os.path.join(self.log_dir, f"{self.app_name}_general_local.log")
        file_handler = RotatingFileHandler(
            general_log_path, 
            maxBytes=self.max_bytes,
            backupCount=self.backup_count,
            encoding='utf-8'
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(estructure)
        self.runLogs.addHandler(file_handler)

        errrr_log_path = os.path.join(self.log_dir, f"{self.app_name}_exceptions_local.log")
        errrr_handler = RotatingFileHandler(
            errrr_log_path,
            maxBytes=self.max_bytes,
            backupCount=self.backup_count,
            encoding='utf-8'
        )
        errrr_handler.setLevel(logging.ERROR)
        errrr_handler.setFormatter(estructure)
        self.runLogs.addHandler(errrr_handler)

        security_log_path = os.path.join(self.log_dir, f"{self.app_name}_security_local.log")
        security_handler = RotatingFileHandler(
            security_log_path,
            maxBytes=self.max_bytes,
            backupCount=self.backup_count,
            encoding='utf-8'
        )
        security_handler.setLevel(logging.INFO)
        security_handler.setFormatter(estructure)
        security_handler.addFilter(self._security_filter)
        self.runLogs.addHandler(security_handler)

        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_handler.setFormatter(estructure)
        self.runLogs.addHandler(console_handler)
    
    def _security_filter(self, record):
        msg = record.getMessage().upper()
        security_keywords = [
            'SEGURIDAD',
            'S.AUTH',
            'S.CIPHER',
            'S.MAC',
            'S.PKI',
            'S.SIGNATURE'
        ]
        return any(keyword in msg for keyword in security_keywords)
    
    def debug(self, msg):
        msg = f"[DEBUG] {msg}"
        self.runLogs.debug(msg)

    def info(self, msg):
        msg = f"[INFO] {msg}"
        self.runLogs.info(msg)

    def warning(self, msg):
        msg = f"[WARNING] {msg}"
        self.runLogs.warning(msg)

    def exception(self, msg, exc_info=False):
        msg = f"[EXCEPTION] {msg}"
        self.runLogs.exception(msg, exc_info=exc_info)

    def critical(self, msg, exc_info=False):
        msg = f"[CRITICAL] {msg}"
        self.runLogs.critical(msg, exc_info=exc_info)
    
    def user_action(self, username, action, details=""):
        msg = f"[USER - '{username}'] {action}"
        if details:
            msg += f" - {details}"
        self.info(msg)

    def security_event(self, event_type, description, severity="info"):
        msg = f"[SECURITY - {event_type.upper()}] {description}"
        if severity == "critical":
            self.critical(msg)
        elif severity == "exception":
            self.exception(msg)
        elif severity == "warning":
            self.warning(msg)
        else:
            self.info(msg)

log_service = ServiceLogs()