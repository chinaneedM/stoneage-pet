# R25 overlay chain — recipes and receipts only

Contains build scripts, exact test fixtures and machine receipts for R25-V1/V2/V3. The three approximately 4.5 MB ZIPs are successive full index snapshots, not independent source archives; their exact SHA-256, size and base chain are recorded in manifest.json and the public resource index. They are intentionally not copied to Git to avoid redundant snapshots. Rebuild requires the exact private base ZIP at each step; those binary packages remain off-Git. Browser verification and official closure remain false.
