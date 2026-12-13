#!/bin/bash


#Name: Omri Sharvit, Student Code:s2, Class code: TMagen77347, Lecturer: Eliran Berkovich

#Timer for the script
script_start_time=$(date +%s)

#Automate HDD and Memory Analysis 
function automate_and_analysis(){
	
# Checking if the user is root "admin privileges"
user_uid=$(id -u)
if [[ $user_uid = "0" ]]; 
		then
			echo "[+] Root privileges confirmed."
		else
			echo "[-] The script must run with the root account, please try again" | tee -a "./error.log" 2>/dev/null
			exit 1
fi

#Requesting the file name from the user
read -p "[?] Please enter the path of the file you want to analyze:" file
#Checking if the file does indeed exist
if [[ -f "$file" ]]; then
    echo "[+] File found: $file"
else
    echo "[-] Error: The file '$file' does not exist or it's an invalid file." | tee -a "./error.log" 2>/dev/null
    exit 1
fi

#Creativity part: Will let the user check the hashes for integrity
#Checking the hashes for the file for integrity
echo "[+] Examining file hashes..."
md5_hash=$(md5sum "$file" | awk '{print $1}')
sha256_hash=$(sha256sum "$file" | awk '{print $1}')
echo "[+] MD5 Hash    : $md5_hash"
echo "[+] SHA256 Hash : $sha256_hash"

#User hashes confirmation
read -p "[?] Do you confirm that these hashes are valid and has not been tempered? (y/n): " confirm_hash
if [[ "$confirm_hash" =~ ^[Yy]$ ]]; 
	then
		echo "[+] The hashes integrity has not been violated, continuing with the analysis..."
	else
		echo "[-] Error: The hashes integrity has been violated" | tee -a "./error.log" 2>/dev/null
    exit 1
fi


#Checking if the forensic tools are installed

#Check and install if bulk_extractor is missing
function bulk_check(){
    command -v bulk_extractor &> /dev/null 
    if [[ $? = "0" ]]; 
		then
			echo "[+] bulk_extractor is installed" 
		else
			echo "[-] bulk_extractor is not installed. Installing bulk_extractor please wait..." 
			apt update ; apt install bulk_extractor -y &> /dev/null
			echo "[+] bulk_extractor has been installed" 
    fi        
}
bulk_check
#Check and install if binwalk is missing
function binwalk_check(){
    command -v binwalk &> /dev/null 
    if [[ $? = "0" ]]; 
		then
			echo "[+] binwalk is installed" 
		else
			echo "[-] binwalk is not installed. Installing binwalk, please wait..." 
			apt update ; apt install binwalk -y &> /dev/null
			echo "[+] binwalk has been installed" 
    fi       
}
binwalk_check 
#Check and install if foremost is missing
function foremost_check(){
    command -v foremost &> /dev/null 
    if [[ $? = "0" ]]; 
		then
			echo "[+] foremost is installed" 
		else
			echo "[-] foremost is not installed. Installing foremost, please wait..." 
			apt update ; apt install foremost -y &> /dev/null
			echo "[+] foremost has been installed" 
    fi    
}
foremost_check  
#Check and install if strings is missing
function strings_check(){
    command -v strings &> /dev/null 
    if [[ $? = "0" ]]; 
		then
			echo "[+] strings is installed" 
		else
			echo "[-] strings is not installed. Installing strings, please wait..." 
			apt update && apt install binutils -y &> /dev/null
			echo "[+] strings has been installed" 
	fi
}
strings_check
# Check if the standalone Volatility binary exists in the directory
function volatility_check(){
    if [[ -f "./volatility_2.5_linux_x64" ]]; 
		then
			echo "[+] Volatility binary found: ./volatility_2.5_linux_x64"
        # Ensure the binary has execution permissions
			chmod +x "./volatility_2.5_linux_x64" 2>/dev/null
        # Set the global variable for volatility command
			VOL_CMD="./volatility_2.5_linux_x64"
		else
			echo "[-] Error: Volatility binary 'volatility_2.5_linux_x64' not found in the current directory." | tee -a "./error.log" 2>/dev/null
			VOL_CMD=""
    fi
}
volatility_check

#creating an output folder and using carving tools
output_folder="./forensics_output_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$output_folder"
echo "[+] Output folder created: $output_folder"

#Using foremost to carve the file
echo "[+] Carving with foremost on your file..."
foremost -i $file -o $output_folder/foremost_output &>/dev/null
sleep 5
echo "[+] Foremost carving finished." 

#Using binwalk to carve the file
echo "[+] Carving with binwalk on your file..."
binwalk -e --run-as=root $file -C $output_folder/binwalk_output &>/dev/null
sleep 5
echo "[+] Binwalk carving finished." 

#Extracting network file if existed and presenting it to the user
echo "[+] Using bulk_extractor on your file..."
bulk_extractor -o $output_folder/bulk_extractor_output $file &> /dev/null
sleep 5
echo "[+] Bulk_extractor finished, checking for network file."
#Checking if the network file and the output folder exists and created
if [ -f $output_folder/bulk_extractor_output/packets.pcap ] || [ -d $output_folder/bulk_extractor_output ];
	then
#Looking for a pcap/network file inside the output folder
		network_file=$(find $output_folder/bulk_extractor_output -name "*.pcap")
		if [[ -n $network_file ]]; 
			then
			#Checking the size of the network file.
				network_size=$(ls -lh $network_file | awk '{print $5}')
				echo "[+] Network file found!"
				echo "[+] Locaiton of the file is at: $network_file"
				echo "[+] Size of the file is: $network_size"
			else
			    echo "[-] No network file has been found."
			    
		fi
fi
#Checking with strings for plain texts like , usernames, passwords , etc.
echo "[+] Extracting with strings for plain text inside the file"
echo "[+] Usernames, passwords, exe files..."
#Using strings to look for plain texts inside the file
strings $file | grep -iE "password|username|exe|login|admin" > $output_folder/strings_output.txt
echo "[+] Strings extracted and saved to: $output_folder/strings_output.txt"
}


# Memory Analysis with Volatility
function analysis_volatility(){
    echo "[+] Checking if the memory file can be analyzed with Volatility..."
    
    # Run imageinfo to check if the file is a valid memory dump using the standalone binary variable
    "$VOL_CMD" -f "$file" imageinfo &> "$output_folder/vol_check.log"
    
    # Checking if the file can run with volatility
    if [[ $? -eq 0 ]]; then
        echo "[+] The file can run with Volatility."
    else
        echo "[-] The file cannot be analyzed with Volatility." | tee -a "./error.log" 2>/dev/null
        exit 1
    fi

    # Saving the memory profile into a variable
    echo "[+] Saving the memory profile into a variable..."
    mem_profile=$(grep -i "Suggested Profile(s)" "$output_folder/vol_check.log" | awk -F ':' '{print $2}' | tr -d ' ' | cut -d ',' -f 1)
    
    if [[ -n "$mem_profile" ]]; then
        echo "[+] Memory profile detected: $mem_profile"
    else
        echo "[-] Error: Could not detect a memory profile" | tee -a "./error.log" 2>/dev/null
        exit 1
    fi

# Process list scan and saving it to a file
echo "[+] Running process list scan on the file..."
"$VOL_CMD" -f "$file" --profile="$mem_profile" pslist > "$output_folder/vol_pslist.txt" 
echo "[+] Process list scan saved to: $output_folder/vol_pslist.txt"

# Network connections scan and saving it to a file
echo "[+] Running network connections scan on the file..."
"$VOL_CMD" -f "$file" --profile="$mem_profile" netscan > "$output_folder/vol_netscan.txt" 
echo "[+] Network connections scan saved to: $output_folder/vol_netscan.txt"

#Extracting Registry information and saving it to a file
echo "[+] Running Registry extraction scan on the file..."
"$VOL_CMD" -f "$file" --profile="$mem_profile" hivelist > "$output_folder/vol_hivelist.txt"
echo "[+] Registry information extracted saved to: $output_folder/vol_hivelist.txt"

}

function results(){

# Calculating the time the script was running
    script_end_time=$(date +%s)
    duration=$((script_end_time - script_start_time))    

    # Calculating the total files and size
    total_files=$(find "$output_folder" -type f | wc -l)
    total_size=$(du -sh "$output_folder" 2>/dev/null | awk '{print $1}')
    
    report_file="$output_folder/forensics_report.txt"

    # Presenting the statistics and saving them to a report file
    {
        echo "=========================================="
        echo "              STATISTICS          "
        echo "=========================================="
        echo "Analyzed Target File : $file"
        echo "MD5 Checksum         : $md5_hash"
        echo "SHA256 Checksum      : $sha256_hash"
        echo "Analysis Timestamp   : $(date)"
        echo "[+] Total analysis duration in seconds: $duration"
        echo "[+] Total output files: $total_files"
        echo "[+] Total size of the files: $total_size"
        echo "[+] The output folder is: $output_folder"
        echo "------------------------------------------"
        echo "=========================================="
    } | tee "$report_file"
    
    echo "[+] Report file saved to: $report_file"
    
#Zipping up all the files
echo "[+] Creating a zip file of all the output files..."
zip_filename="${output_folder}.zip"
#Creating the zip file
zip -r "$zip_filename" "$output_folder" &> /dev/null
echo "[+] Zip file has been created: $zip_filename"

}

automate_and_analysis
analysis_volatility
results
