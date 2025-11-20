"""Logging configuration with IST timezone and Apache CLF format"""
import logging
import sys
import pytz
import logging_loki

from datetime import datetime
from logging import Formatter, StreamHandler
from typing import Any

class ISTFormatter(Formatter):
    """Custom formatter that uses IST timezone"""
    
    def formatTime(self, record, datefmt=None):
        """Format time in IST timezone"""
        ist = pytz.timezone("Asia/Kolkata")
        dt = datetime.fromtimestamp(record.created, ist)
        if datefmt:
            s = dt.strftime(datefmt)
        else:
            s = dt.strftime("%Y-%m-%d %H:%M:%S %z")
        return s

def setup_logging() -> logging.Logger:
    """Setup logging with IST timezone and structured JSON format"""
    logger = logging.getLogger("scanner-service")
    logger.setLevel(logging.INFO)
    
    # Remove existing handlers
    logger.handlers = []
    
    # Console handler with IST timezone
    console_handler = StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    
    # Use structured JSON format for application logs
    formatter = ISTFormatter(
        '{"timestamp": "%(asctime)s", "service": "scanner-service", '
        '"level": "%(levelname)s", "message": "%(message)s", '
        '"module": "%(name)s", "function": "%(funcName)s", "line": %(lineno)d}'
    )
    console_handler.setFormatter(formatter)    
    logger.addHandler(console_handler)
    
    loki_api_url = "https://logs-prod-028.grafana.net/loki/api/v1/push"
    loki_user_id = "user_id"
    loki_auth_token = "auth_token"
    
    loki_tags = {
            "service": "scanner-service"
        }
    
    loki_handler = logging_loki.LokiHandler(
            url=loki_api_url,
            tags=loki_tags,
            auth=(loki_user_id, loki_auth_token),
            version="1",
        )
    loki_handler.setLevel(logging.INFO)
    logger.addHandler(loki_handler)
    
    return logger

