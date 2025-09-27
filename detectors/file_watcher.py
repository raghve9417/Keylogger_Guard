"""
File Watcher Module
Monitors file system for suspicious file operations that may indicate keylogger activity.
"""

import os
import time
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from datetime import datetime
import re

class KeyloggerFileHandler(FileSystemEventHandler):
    """Custom file event handler for detecting keylogger-related file operations."""
    
    def __init__(self, alert_manager, logger):
        self.alert_manager = alert_manager
        self.logger = logger
        
        # Suspicious file patterns
        self.suspicious_patterns = [
            r'.*key.*log.*', r'.*keystroke.*', r'.*capture.*',
            r'.*input.*log.*', r'.*screen.*shot.*', r'.*password.*',
            r'.*credential.*', r'.*\.klog$', r'.*\.keylog$'
        ]
        
        # Suspicious file extensions
        self.suspicious_extensions = ['.log', '.txt', '.dat', '.tmp']
        
        # Rate limiting for alerts
        self.recent_alerts = {}
        self.alert_cooldown = 60  # seconds
    
    def on_created(self, event):
        """Handle file creation events."""
        if not event.is_directory:
            self._check_suspicious_file(event.src_path, "created")
    
    def on_modified(self, event):
        """Handle file modification events."""
        if not event.is_directory:
            self._check_suspicious_file(event.src_path, "modified")
    
    def _check_suspicious_file(self, file_path, action):
        """Check if a file operation is suspicious."""
        filename = os.path.basename(file_path).lower()
        
        # Check against suspicious patterns
        is_suspicious = False
        reason = ""
        
        # Pattern matching
        for pattern in self.suspicious_patterns:
            if re.search(pattern, filename, re.IGNORECASE):
                is_suspicious = True
                reason = f"matches suspicious pattern: {pattern}"
                break
        
        # Check file extension and location
        if not is_suspicious:
            file_ext = os.path.splitext(filename)[1].lower()
            if file_ext in self.suspicious_extensions:
                # Check if in suspicious location
                if any(sus_dir in file_path for sus_dir in ['/tmp/', '/.', '/var/tmp/']):
                    is_suspicious = True
                    reason = f"suspicious file extension {file_ext} in hidden/temp location"
        
        # Check file size and content patterns (for text files)
        if not is_suspicious and filename.endswith(('.txt', '.log')):
            try:
                if os.path.getsize(file_path) > 0:
                    is_suspicious = self._check_file_content(file_path)
                    if is_suspicious:
                        reason = "contains suspicious content patterns"
            except (OSError, PermissionError):
                pass
        
        if is_suspicious:
            self._report_suspicious_file(file_path, action, reason)
    
    def _check_file_content(self, file_path):
        """Check file content for keylogger-like patterns."""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(1024)  # Read first 1KB
                
                # Look for patterns that suggest keystroke logging
                suspicious_content_patterns = [
                    r'key\s*:\s*\w+', r'pressed\s*:\s*\w+', r'typed\s*:\s*',
                    r'password\s*:\s*', r'username\s*:\s*', r'login\s*:\s*',
                    r'\[.*\]\s*[a-zA-Z0-9]+', r'timestamp.*key.*'
                ]
                
                for pattern in suspicious_content_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        return True
                
        except (OSError, PermissionError, UnicodeDecodeError):
            pass
        
        return False
    
    def _report_suspicious_file(self, file_path, action, reason):
        """Report suspicious file activity with rate limiting."""
        # Rate limiting to avoid spam
        current_time = time.time()
        if file_path in self.recent_alerts:
            if current_time - self.recent_alerts[file_path] < self.alert_cooldown:
                return
        
        self.recent_alerts[file_path] = current_time
        
        message = f"Suspicious file {action}: {file_path} ({reason})"
        self.alert_manager.create_alert("FILE", message, "medium")
        self.logger.log_event("FILE_WATCHER", message, "warning")

class FileWatcher:
    """File system watcher for detecting keylogger-related file operations."""
    
    def __init__(self, alert_manager, logger):
        self.alert_manager = alert_manager
        self.logger = logger
        self.observer = Observer()
        self.running = False
        
        # Directories to monitor
        self.watch_directories = [
            '/tmp',
            '/var/tmp',
            os.path.expanduser('~/.local'),
            os.path.expanduser('~/Documents'),
            '/var/log'
        ]
    
    def start_monitoring(self):
        """Start file system monitoring."""
        self.running = True
        self.logger.log_event("FILE_WATCHER", "File system monitoring started", "info")
        
        # Create event handler
        event_handler = KeyloggerFileHandler(self.alert_manager, self.logger)
        
        # Set up watchers for each directory
        for directory in self.watch_directories:
            if os.path.exists(directory):
                try:
                    self.observer.schedule(event_handler, directory, recursive=True)
                    self.logger.log_event("FILE_WATCHER", f"Watching directory: {directory}", "info")
                except PermissionError:
                    self.logger.log_event("FILE_WATCHER", f"Permission denied for directory: {directory}", "warning")
        
        # Start the observer
        self.observer.start()
        
        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop_monitoring()
    
    def stop_monitoring(self):
        """Stop file system monitoring."""
        self.running = False
        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join()
        self.logger.log_event("FILE_WATCHER", "File system monitoring stopped", "info")