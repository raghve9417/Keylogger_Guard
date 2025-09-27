"""
Hook Detector Module
Detects potential keyboard hooks and injection attempts that keyloggers use.
"""

import psutil
import time
import threading
import os
import subprocess
from datetime import datetime

class HookDetector:
    """Detects system hooks and injection techniques used by keyloggers."""
    
    def __init__(self, alert_manager, logger):
        self.alert_manager = alert_manager
        self.logger = logger
        self.running = False
        self.scan_interval = 10
    
    def start_monitoring(self):
        """Start hook detection monitoring."""
        self.running = True
        self.logger.log_event("HOOK_DETECTOR", "Hook detection started", "info")
        
        while self.running:
            try:
                self._scan_for_hooks()
                self._check_library_injections()
                self._monitor_input_devices()
                time.sleep(self.scan_interval)
            except Exception as e:
                self.logger.log_event("HOOK_DETECTOR", f"Error in hook detection: {e}", "error")
                time.sleep(self.scan_interval)
    
    def stop_monitoring(self):
        """Stop hook detection monitoring."""
        self.running = False
        self.logger.log_event("HOOK_DETECTOR", "Hook detection stopped", "info")
    
    def _scan_for_hooks(self):
        """Scan for suspicious hook-related processes and connections."""
        # Look for processes with suspicious network connections
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                proc_info = proc.info
                # Get connections directly from the process object
                connections = proc.connections()
                
                # Check for suspicious network activity
                if self._has_suspicious_connections(connections):
                    message = f"Process {proc_info['name']} (PID: {proc_info['pid']}) has suspicious network connections"
                    self.alert_manager.create_alert("HOOK", message, "medium")
                    self.logger.log_event("HOOK_DETECTOR", message, "warning")
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    
    def _has_suspicious_connections(self, connections):
        """Check if process connections are suspicious."""
        suspicious_ports = [22, 23, 80, 443, 993, 995]  # Common data exfiltration ports
        external_connections = 0
        
        for conn in connections:
            if hasattr(conn, 'raddr') and conn.raddr:
                # Check for external connections
                if not conn.raddr.ip.startswith(('127.', '192.168.', '10.', '172.')):
                    external_connections += 1
                    
                # Check for suspicious ports
                if conn.raddr.port in suspicious_ports:
                    return True
        
        # Flag processes with many external connections
        return external_connections > 5
    
    def _check_library_injections(self):
        """Check for suspicious library injections."""
        try:
            # Check for processes with unusual memory mappings
            for proc in psutil.process_iter(['pid', 'name', 'memory_maps']):
                try:
                    proc_info = proc.info
                    if self._has_suspicious_memory_maps(proc, proc_info):
                        message = f"Process {proc_info['name']} (PID: {proc_info['pid']}) has suspicious memory mappings"
                        self.alert_manager.create_alert("INJECTION", message, "high")
                        self.logger.log_event("HOOK_DETECTOR", message, "warning")
                        
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                    
        except Exception as e:
            self.logger.log_event("HOOK_DETECTOR", f"Error checking library injections: {e}", "error")
    
    def _has_suspicious_memory_maps(self, proc, proc_info):
        """Check if a process has suspicious memory mappings."""
        try:
            # This is a simplified check - in a real system you'd look for:
            # - DLLs loaded from unusual locations
            # - Unsigned libraries
            # - Libraries with suspicious names
            memory_maps = proc.memory_maps()
            
            suspicious_paths = ['/tmp/', '/.', '/dev/shm/', '/var/tmp/']
            
            for mmap in memory_maps:
                if hasattr(mmap, 'path') and mmap.path:
                    for sus_path in suspicious_paths:
                        if sus_path in mmap.path and mmap.path.endswith(('.so', '.dll')):
                            return True
            
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        
        return False
    
    def _monitor_input_devices(self):
        """Monitor input device access patterns."""
        try:
            # Check for processes accessing input devices
            input_devices = ['/dev/input/', '/proc/bus/input/']
            
            for proc in psutil.process_iter(['pid', 'name', 'open_files']):
                try:
                    proc_info = proc.info
                    open_files = proc_info.get('open_files', [])
                    
                    # Check for direct input device access
                    for file_info in open_files:
                        if hasattr(file_info, 'path'):
                            for input_dev in input_devices:
                                if input_dev in file_info.path:
                                    # Whitelist legitimate processes
                                    if not self._is_legitimate_input_user(proc_info['name']):
                                        message = f"Process {proc_info['name']} (PID: {proc_info['pid']}) accessing input device: {file_info.path}"
                                        self.alert_manager.create_alert("INPUT_ACCESS", message, "high")
                                        self.logger.log_event("HOOK_DETECTOR", message, "warning")
                                        
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                    
        except Exception as e:
            self.logger.log_event("HOOK_DETECTOR", f"Error monitoring input devices: {e}", "error")
    
    def _is_legitimate_input_user(self, process_name):
        """Check if a process legitimately uses input devices."""
        legitimate_processes = [
            'Xorg', 'wayland', 'gdm', 'lightdm', 'sddm',
            'gnome-shell', 'kwin', 'mutter', 'systemd',
            'udevd', 'inputattach'
        ]
        
        return any(legit in process_name for legit in legitimate_processes)