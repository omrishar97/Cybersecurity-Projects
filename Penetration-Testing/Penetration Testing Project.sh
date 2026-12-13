#!/bin/bash

# Name: Omri Sharvit, Student Code: s2, Class code: TMagen77347, Lecturer: Eliran Berkovich

# Checking if the user is root "admin privileges"
user_uid=$(id -u)
if [[ "$user_uid" -eq 0 ]]; then
    echo "[+] Root privileges confirmed."
else
    echo "[-] The script must run with the root account, please try again" | tee -a "./error.log" 2>/dev/null
    exit 1
fi

# The Creativity, error handling, verify that all the tools exists before starting the scans
check_dependencies() 
{
    required_tools=("nmap" "hydra" "searchsploit" "zip")
    missing_tools=()

    for tool in "${required_tools[@]}"; 
		do
			if ! command -v "$tool" >/dev/null 2>&1; 
				then
					missing_tools+=("$tool")
        fi
    done

    if [[ "${#missing_tools[@]}" -gt 0 ]]; 
		then
			echo "[-] Missing required tool(s): ${missing_tools[*]}" | tee -a "./error.log" 2>/dev/null
			echo "[-] Please install the missing tool(s) and run the script again."
        exit 1
    fi

    echo "[+] All required tools verified (nmap, hydra, searchsploit, zip)."
}
# ==============================================================================
# Welcome message
# ==============================================================================
show_welcome() 
{
    echo "========================================================================"
    echo "              WELCOME TO PROJECT VULNER - PENETRATION TESTING           "
    echo "========================================================================"
}

# Display current stage in the terminal
show_stage() {
    stage_num="$1"
    stage_desc="$2"
    echo ""
    echo "========================================================================"
    echo "[Stage $stage_num] $stage_desc"
    echo "========================================================================"
}

# Getting the User Input
user_input() 
{
    read -rp "[+] Please enter the network you want to be scanned: " target

    # Validate single IPv4, CIDR (/0-/32), or last-octet range (-0..-255)
    ip_octet="(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    ipv4_addr="(${ip_octet}\.){3}${ip_octet}"
    cidr_mask="/(3[0-2]|[12]?[0-9])"
    octet_range="-${ip_octet}"

    if [[ "$target" =~ ^${ipv4_addr}(${cidr_mask}|${octet_range})?$ ]]; 
		then
			echo "[+] Valid target: $target"
		else
			echo "[-] Invalid target input. Use an IPv4 address, CIDR (e.g. /24), or last-octet range."
        exit 1
    fi

    # Output directory where all log and result files will be saved
    read -rp "[+] Please enter the output directory for the files: " out_dir
    if [[ -z "$out_dir" ]]; 
		then
			echo "[-] Output directory cannot be empty."
        exit 1
    fi
    mkdir -p "$out_dir"
    echo "[+] Output directory ready: $out_dir"

    # Scan mode selection (Basic or Full)
    read -rp "[+] Please choose either a basic scan or a full scan (basic/full): " scan_choice
    scan_choice="${scan_choice,,}"

    if [[ "$scan_choice" != "basic" && "$scan_choice" != "full" ]]; 
		then
			echo "[-] Invalid scan mode '$scan_choice'. Please choose 'basic' or 'full'."
        exit 1
    fi
    show_stage "1" "Scanning Target ($scan_choice)"
    echo "[+] Selected scan mode: $scan_choice"
    echo "[+] Scanning the target..."
    
    #The basic and full scans will be working here
    if [[ $scan_choice == 'basic' ]]
		then
			nmap -Pn -sS -sU -sV --open --top-ports 100 -oA "$out_dir/basic_scan" "$target" >/dev/null 2>&1
			weakpasscheck
		else
			nmap -Pn -sS -sU -sV --open --top-ports 100 --script vuln -oA "$out_dir/full_scan" "$target" >/dev/null 2>&1
			weakpasscheck
			mapvuln
	fi
}

# Function for checking and brute forcing weak credentials for SSH, FTP, Telnet, and RDP with Hydra
weakpasscheck() 
{
	show_stage "2" "Weak Credential Check (Hydra)"
    pass_file="./password.lst"
    log_file="$out_dir/weak_creds.log"
    nmap_file="$out_dir/${scan_choice}_scan.nmap"

    # Create built-in password.lst if it doesn't exist yet
    if [[ ! -f "$pass_file" ]]; 
		then
			echo -e "msfadmin\npassword\n123456\nadmin\npassword123" > "$pass_file"
    fi

    if [[ ! -f "$nmap_file" ]]; 
		then
			echo "[-] Scan file not found: $nmap_file" | tee -a "$log_file"
        return 1
    fi

    # Match only open login ports (21, 22, 23, 3389) so NSE script output lines aren't mixed in
    open_services=$(grep -iE "^(21|22|23|3389)/(tcp|udp)[[:space:]]+open" "$nmap_file")

    echo ""
    echo "[*] Matching login services/ports from scan:" | tee -a "$log_file"
    if [[ -n "$open_services" ]]; 
		then
			echo "$open_services" | tee -a "$log_file"
		else
        echo "  No FTP (21), SSH (22), Telnet (23), or RDP (3389) services found." | tee -a "$log_file"
        return 0
    fi

    # Ask whether to use a custom password list or built-in password.lst
    while true; 
		do
        read -rp "[?] Would you like to provide your own password list file? [Y/N]: " pass_choice
        case "${pass_choice,,}" in
            y|yes)
                read -rp "[+] Enter the full path of your custom password list: " custom_pass
                if [[ -f "$custom_pass" ]]; 
					then
						pass_file="$custom_pass"
						echo "[+] Using custom password list: $pass_file" | tee -a "$log_file"
                    break
                else
                    echo "[-] File not found: '$custom_pass'. Please try again."
                fi
                ;;
            n|no)
                echo "[+] Using built-in password list: $pass_file" | tee -a "$log_file"
                break
                ;;
            *)
                echo "[-] Invalid input. Please enter Y or N."
                ;;
        esac
    done

    read -rp "[?] Username to test (press Enter for 'admin'): " target_user
    target_user="${target_user:-admin}"

    # Check and brute-force each service if open in the scan results (save full log, hide [STATUS] spam on screen)
    if grep -qE "^21/tcp[[:space:]]+open" <<< "$open_services"; 
		then
			echo "[*] FTP detected — running Hydra..." | tee -a "$log_file"
			hydra -l "$target_user" -P "$pass_file" -s 21 -t 4 -I "$target" ftp 2>&1 | tee -a "$log_file" | grep -vE "^\[STATUS\]"
    fi

    if grep -qE "^22/tcp[[:space:]]+open" <<< "$open_services"; 
		then
			echo "[*] SSH detected — running Hydra..." | tee -a "$log_file"
			hydra -l "$target_user" -P "$pass_file" -s 22 -t 4 -I "$target" ssh 2>&1 | tee -a "$log_file" | grep -vE "^\[STATUS\]"
    fi

    if grep -qE "^23/tcp[[:space:]]+open" <<< "$open_services"; 
		then
			echo "[*] Telnet detected — running Hydra..." | tee -a "$log_file"
			hydra -l "$target_user" -P "$pass_file" -s 23 -t 4 -I "$target" telnet 2>&1 | tee -a "$log_file" | grep -vE "^\[STATUS\]"
    fi

    if grep -qE "^3389/tcp[[:space:]]+open" <<< "$open_services";
		then
			echo "[*] RDP (Windows/Terminal Services) detected — running Hydra..." | tee -a "$log_file"
			hydra -l "$target_user" -P "$pass_file" -s 3389 -t 4 -I "$target" rdp 2>&1 | tee -a "$log_file" | grep -vE "^\[STATUS\]"
    fi
}

# Mapping out the vulnerabilities from the NSE and searchsploit
# Saves full details to $vuln_report while displaying a concise preview on screen
mapvuln() {
	show_stage "3" "Vulnerability Mapping (NSE & Searchsploit)"
    nmap_file="$out_dir/full_scan.nmap"
    vuln_report="$out_dir/vulnerabilities.txt"

    if [[ ! -f "$nmap_file" ]]; 
		then
			echo "[-] Full scan file not found: $nmap_file"
        return 1
    fi

    echo "Mapping out the vulnerabilities (full output saved to $vuln_report)..."

    nse_lines=$(grep -E "^[0-9]+/(tcp|udp)[[:space:]]+open|^\|" "$nmap_file")

    {
        echo "=== NSE Vulnerability Findings ==="
        echo "$nse_lines"
        echo ""
        echo "=== Searchsploit Possible Exploits ==="
    } > "$vuln_report" 2>/dev/null

    echo ""
    echo "--- [NSE Preview - top 25 lines; full output in $vuln_report] ---"
    echo "$nse_lines" | head -n 25

    # Extract the service versions from the scan
    services=$(grep -E "^[0-9]+/(tcp|udp)[[:space:]]+open" "$nmap_file" \
        | awk '{for (i=4; i<=NF; i++) printf "%s ", $i; print ""}' \
        | sed -E 's/\([^)]*\)//g; s/[[:space:]]+$//' \
        | sort -u)

    # Go through each service, save full searchsploit output to file, show preview on screen
    while IFS= read -r svc; 
		do
			[[ -z "$svc" ]] && continue
			query=$(awk '{print $1, $2}' <<< "$svc" | sed 's/[[:space:]]*$//')
			[[ -z "$query" ]] && continue

        ss_out=$(searchsploit "$query" 2>/dev/null)

        {
            echo ""
            echo "[*] Searchsploit for: $query"
            echo "$ss_out"
        } >> "$vuln_report"

        echo ""
        echo "[*] Searchsploit preview for: $query (top 8 lines; full list in $vuln_report)"
        echo "$ss_out" | head -n 8
    done <<< "$services"
}

# Log Results, user can search for the results from the scans and brute force here
# and the user can save everything into a zip file
logresults()
{
    show_stage "4" "Final Results, Search & Archive"

    scan_file="$out_dir/${scan_choice}_scan.nmap"
    creds_log="$out_dir/weak_creds.log"
    vuln_file="$out_dir/vulnerabilities.txt"

    # Show a concise summary on screen while full files remain available in $out_dir
    echo ""
    echo "==================== FINDINGS SUMMARY (FULL FILES IN $out_dir) ===================="

    if [[ -f "$scan_file" ]]; 
		then
			echo ""
			echo "--- [Open Ports & Services Preview from $scan_file] ---"
			grep -E "^Nmap scan report|^Host is up|^[0-9]+/(tcp|udp)[[:space:]]+open" "$scan_file"
    fi

    if [[ -f "$creds_log" ]]; 
		then
			echo ""
			echo "--- [Weak Credentials Check: $creds_log] ---"
			grep -vE "^\[STATUS\]" "$creds_log"
    fi

    if [[ "$scan_choice" == "full" && -f "$vuln_file" ]]; 
		then
			echo ""
			echo "--- [Vulnerability Mapping Preview: $vuln_file (top 30 lines)] ---"
			head -n 30 "$vuln_file"
    fi

    echo ""
    echo "===================================================================================="

    # The user can search through the full results in $out_dir here
    while true; 
		do
			echo ""
			read -rp "[?] Would you like to search inside the results? [Y/N]: " search_choice
        case "${search_choice,,}" in
            y|yes)
                read -rp "[+] Enter keyword to search for: " search_term
                if [[ -z "$search_term" ]]; 
					then
						echo "[-] Search keyword cannot be empty."
                    continue
                fi
                echo ""
                echo "[*] Matches for '$search_term' in '$out_dir' (showing up to 25 lines):"
                grep -rnHi --color=auto "$search_term" "$out_dir" 2>/dev/null | head -n 25 || echo "  No matches found for '$search_term'."
                ;;
            n|no)
                break
                ;;
            *)
                echo "[-] Invalid input. Please enter Y or N."
                ;;
        esac
    done

    # The user can save all the results into a zip file
    while true; 
		do
			echo ""
			read -rp "[?] Would you like to save all results into a zip file? [Y/N]: " zip_choice
        case "${zip_choice,,}" in
            y|yes)
                if ! command -v zip >/dev/null 2>&1;
					then
						echo "[-] 'zip' command not found. Install it with: apt update && apt install -y zip"
                    break
                fi

                default_zip="${out_dir%/}_results.zip"
                read -rp "[+] Enter output zip filename (press Enter for '$default_zip'): " zip_name
                zip_name="${zip_name:-$default_zip}"
                [[ "$zip_name" != *.zip ]] && zip_name="${zip_name}.zip"

                if zip -r "$zip_name" "$out_dir" >/dev/null 2>&1; 
					then
						echo "[+] Results archived successfully to: $zip_name"
                else
						echo "[-] Failed to create zip archive: $zip_name"
                fi
                break
                ;;
            n|no)
                echo "[*] Skipping zip archive."
                break
                ;;
            *)
                echo "[-] Invalid input. Please enter Y or N."
                ;;
        esac
    done
}

check_dependencies
show_welcome
user_input
logresults
