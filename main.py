#!/usr/bin/env python3
"""
Cybersecurity Keylogger Detection System
Main entry point for the keylogger detection and monitoring system.
"""

import argparse
import threading
import time
import sys
from datetime import datetime
from colorama import init, Fore, Style

from detectors.process_monitor import ProcessMonitor
from detectors.file_watcher import FileWatcher
from detectors.hook_detector import HookDetector
from utils.logger import SecurityLogger
from utils.alert_manager import AlertManager
from simulator.keylogger_sim import KeyloggerSimulator

# Initialize colorama for cross-platform colored output
init()

class KeyloggerDetectionSystem:
    """Main controller for the keylogger detection system."""
    
    def __init__(self, config=None):
        self.config = config or self._default_config()
        self.logger = SecurityLogger()
        self.alert_manager = AlertManager(self.logger)
        
        # Initialize detection modules
        self.process_monitor = ProcessMonitor(self.alert_manager, self.logger)
        self.file_watcher = FileWatcher(self.alert_manager, self.logger)
        self.hook_detector = HookDetector(self.alert_manager, self.logger)
        
        # Control flags
        self.running = False
        self.threads = []
    
    def _default_config(self):
        """Default configuration for the detection system."""
        return {
            'scan_interval': 5,  # seconds
            'watch_directories': ['/tmp', '/var/log', '~/.local'],
            'alert_threshold': 'medium',
            'log_level': 'info'
        }
    
    def start_monitoring(self):
        """Start all detection modules in separate threads."""
        if self.running:
            print(f"{Fore.YELLOW}System is already running{Style.RESET_ALL}")
            return
        
        self.running = True
        print(f"{Fore.GREEN}Starting Keylogger Detection System...{Style.RESET_ALL}")
        self.logger.log_event("SYSTEM", "Detection system started", "info")
        
        # Start detection threads
        threads_config = [
            ("Process Monitor", self.process_monitor.start_monitoring),
            ("File Watcher", self.file_watcher.start_monitoring),
            ("Hook Detector", self.hook_detector.start_monitoring)
        ]
        
        for name, target in threads_config:
            thread = threading.Thread(target=target, daemon=True, name=name)
            thread.start()
            self.threads.append(thread)
            print(f"{Fore.CYAN}Started {name}{Style.RESET_ALL}")
        
        print(f"{Fore.GREEN}All detection modules active. Press Ctrl+C to stop.{Style.RESET_ALL}")
    
    def stop_monitoring(self):
        """Stop all detection modules."""
        self.running = False
        print(f"\n{Fore.YELLOW}Stopping detection system...{Style.RESET_ALL}")
        
        # Stop all detection modules
        self.process_monitor.stop_monitoring()
        self.file_watcher.stop_monitoring()
        self.hook_detector.stop_monitoring()
        
        self.logger.log_event("SYSTEM", "Detection system stopped", "info")
        print(f"{Fore.RED}Detection system stopped{Style.RESET_ALL}")
    
    def display_status(self):
        """Display current system status and statistics."""
        print(f"\n{Fore.CYAN}=== Keylogger Detection System Status ==={Style.RESET_ALL}")
        print(f"Status: {Fore.GREEN}Running{Style.RESET_ALL}" if self.running else f"Status: {Fore.RED}Stopped{Style.RESET_ALL}")
        print(f"Active Threads: {len([t for t in self.threads if t.is_alive()])}")
        print(f"Scan Interval: {self.config['scan_interval']} seconds")
        print(f"Alert Threshold: {self.config['alert_threshold']}")
        
        # Display recent alerts
        recent_alerts = self.alert_manager.get_recent_alerts(5)
        if recent_alerts:
            print(f"\n{Fore.YELLOW}Recent Alerts:{Style.RESET_ALL}")
            for alert in recent_alerts:
                color = Fore.RED if alert['level'] == 'high' else Fore.YELLOW if alert['level'] == 'medium' else Fore.CYAN
                print(f"  {color}[{alert['timestamp']}] {alert['message']}{Style.RESET_ALL}")
        else:
            print(f"\n{Fore.GREEN}No recent alerts{Style.RESET_ALL}")
    
    def run_simulator(self):
        """Run the keylogger simulator for testing detection."""
        simulator = KeyloggerSimulator(self.logger)
        print(f"{Fore.MAGENTA}Starting keylogger simulator for testing...{Style.RESET_ALL}")
        simulator.simulate_keylogger_activity()

def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Cybersecurity Keylogger Detection System")
    parser.add_argument('--mode', choices=['monitor', 'simulate', 'status'], 
                       default='monitor', help='Operation mode')
    parser.add_argument('--interval', type=int, default=5,
                       help='Scan interval in seconds (default: 5)')
    parser.add_argument('--threshold', choices=['low', 'medium', 'high'],
                       default='medium', help='Alert threshold level')
    
    args = parser.parse_args()
    
    # Create configuration from arguments
    config = {
        'scan_interval': args.interval,
        'alert_threshold': args.threshold,
        'watch_directories': ['/tmp', '/var/log', '~/.local'],
        'log_level': 'info'
    }
    
    # Initialize detection system
    detection_system = KeyloggerDetectionSystem(config)
    
    try:
        if args.mode == 'monitor':
            detection_system.start_monitoring()
            # Keep main thread alive and display periodic status
            while detection_system.running:
                time.sleep(10)
                detection_system.display_status()
                
        elif args.mode == 'simulate':
            detection_system.run_simulator()
            
        elif args.mode == 'status':
            detection_system.display_status()
            
    except KeyboardInterrupt:
        detection_system.stop_monitoring()
        print(f"\n{Fore.GREEN}Program terminated by user{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}Error: {e}{Style.RESET_ALL}")
        detection_system.logger.log_event("SYSTEM", f"Error: {e}", "error")

if __name__ == "__main__":
    main()