# LogSentry

A beginner Python tool that parses a login log and summarises successful and failed logins.

## Legal and ethical note
Scanning or attacking systems you do not own or have written permission to test is illegal.
Only analyse logs from systems you own or have written permission to use.
This project uses only generated sample logs with made-up users and private IP addresses.

## Run
    python logsentry.py
    python logsentry.py path/to/other.log

## Log format
    YYYY-MM-DD HH:MM:SS user=<name> ip=<address> status=SUCCESS|FAILED

Lines that do not match are counted and skipped.
Detects possible brute-force attempts: 5 or more failed logins from one IP within 5 minutes.