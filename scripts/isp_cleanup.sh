#!/bin/bash

NAS_BASE="/mnt/nas_isp"

find "$NAS_BASE/Airtel" "$NAS_BASE/TATA" \
-type f -mtime +10 -delete
