import os
import logging
from logging.handlers import RotatingFileHandler

# Ensure logs directory exists
os.makedirs("logs", exist_ok=True)

# Format for logs
formatter = logging.Formatter(
    fmt='[%(asctime)s] %(levelname)s [%(name)s.%(funcName)s:%(lineno)d] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

def setup_logger(name, log_file, level=logging.INFO):
    """Function setup as many loggers as you want"""
    handler = RotatingFileHandler(f"logs/{log_file}", maxBytes=5*1024*1024, backupCount=3)
    handler.setFormatter(formatter)

    logger = logging.getLogger(name)
    logger.setLevel(level)
    
    # Avoid duplicate handlers if logger is already configured
    if not logger.handlers:
        logger.addHandler(handler)
        
        # Also print to console
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

    return logger

# Create specific loggers
fetch_logger = setup_logger('fetcher', 'email_fetch.log')
analysis_logger = setup_logger('analyzer', 'analysis.log')
error_logger = setup_logger('error', 'error.log', level=logging.ERROR)
