# Cybersecurity Keylogger Detection System

## Overview

This is a comprehensive cybersecurity system designed to detect and monitor keylogger activities on a system. The application uses multiple detection techniques including process monitoring, file system watching, and hook detection to identify suspicious keylogger behavior. It includes a simulator for testing detection capabilities and provides real-time alerts with different severity levels.

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Core Architecture Pattern
The system follows a modular architecture with a central controller (`KeyloggerDetectionSystem`) that coordinates multiple specialized detection modules. Each detector runs in its own thread for concurrent monitoring.

### Detection Engine Components

**Process Monitor (`process_monitor.py`)**
- Continuously scans running processes for suspicious names, paths, and behaviors
- Uses psutil library for system process information
- Implements whitelisting to reduce false positives
- Problem solved: Identifies keyloggers running as processes

**File Watcher (`file_watcher.py`)**
- Monitors file system events using the watchdog library
- Detects suspicious file creation/modification patterns
- Uses regex patterns to identify keylogger-related files
- Problem solved: Catches keyloggers that write logs to disk

**Hook Detector (`hook_detector.py`)**
- Detects system hooks and injection techniques
- Monitors library injections and input device access
- Scans for suspicious network connections from processes
- Problem solved: Identifies keyloggers using system hooks

### Support Systems

**Alert Management (`alert_manager.py`)**
- Centralized alert system with severity levels (low, medium, high, critical)
- Color-coded console output using colorama
- Thread-safe alert storage with deque for recent alerts
- Rate limiting to prevent alert spam

**Security Logger (`logger.py`)**
- JSON-structured logging system
- Thread-safe file operations
- Timestamped events with source attribution
- Supports log filtering and retrieval

**Simulator (`keylogger_sim.py`)**
- Safe testing environment for detection capabilities
- Simulates various keylogger behaviors without actual malicious activity
- Multi-threaded simulation of different attack vectors
- Essential for system validation

### Threading Architecture
The system uses Python threading for concurrent operations:
- Main controller manages detector threads
- Each detector runs independently with configurable intervals
- Thread-safe data structures used throughout (locks, deques)

### Configuration System
Default configuration with overridable parameters:
- Scan intervals for each detector
- Watch directories for file monitoring
- Alert thresholds and log levels
- Whitelists and suspicious pattern definitions

## External Dependencies

**Core Python Libraries**
- `psutil`: System and process information gathering
- `watchdog`: File system event monitoring  
- `threading`: Concurrent detection operations
- `colorama`: Cross-platform colored console output

**Standard Library Dependencies**
- `argparse`: Command-line argument parsing
- `datetime`: Timestamp management
- `json`: Structured logging format
- `re`: Pattern matching for suspicious indicators
- `os`: File system operations
- `subprocess`: Process execution for advanced detection
- `collections.deque`: Thread-safe alert storage

**System Requirements**
- Unix/Linux-based system (references `/tmp`, `/var/log` directories)
- Read access to system processes and file system
- Network monitoring capabilities for connection analysis

The system is designed to run on Unix-like operating systems and requires appropriate permissions to monitor system processes and file operations effectively.