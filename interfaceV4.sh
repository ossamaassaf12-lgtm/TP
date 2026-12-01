#!/bin/bash

MEDIA_DIR="/media/admin"           
TEMP_DIR="/home/admin/sas_temp"     
SHRED_PASSES=3                      


error_box() { zenity --error --title="Error" --text="$1" 2>/dev/null; }
info_box()  { zenity --info  --title="Info"  --text="$1" 2>/dev/null; }


secure_wipe_temp() {
	if [[ -d "$TEMP_DIR" ]]; then
		find "$TEMP_DIR" -type f -exec shred -fuz -n "$SHRED_PASSES" {} +
		rm -rf "$TEMP_DIR"
	fi
}


get_single_usb() {
	local sticks=()
	local dir
	for dir in "$MEDIA_DIR"/*; do
		[[ -d "$dir" ]] && sticks+=("$dir")
	done

	if (( ${#sticks[@]} == 0 )); then
		error_box "No USB stick detected. Please plug in a stick."
		return 1
	fi
	if (( ${#sticks[@]} > 1 )); then
		error_box "Several USB sticks detected. Please plug in only one stick."
		return 1
	fi

	echo "${sticks[0]}"
}



clamav_usb() {
	local usb
	usb=$(get_single_usb) || return

	echo "Updating ClamAV signatures..."
	if ! freshclam; then
		echo "Warning: freshclam failed, scanning with existing signatures."
	fi

	echo "Scanning $usb ..."
	clamscan -r --remove "$usb"
	case $? in
		0) info_box "Scan complete: no malware found." ;;
		1) info_box "Scan complete: malware was found and removed.\nCheck the terminal output for details." ;;
		*) error_box "The scan ended with an error. Check the terminal output." ;;
	esac
}

copy_usb_to_rasp() {
	local usb
	usb=$(get_single_usb) || return

	secure_wipe_temp
	mkdir -p "$TEMP_DIR"


	if cp -r "$usb"/. "$TEMP_DIR"/; then
		info_box "Copy to the Raspberry Pi complete.\nYou can now unplug the client stick."
	else
		error_box "Copy from the USB stick failed."
	fi
}

copy_rasp_to_usb() {
	if [[ ! -d "$TEMP_DIR" ]] || [[ -z "$(ls -A "$TEMP_DIR")" ]]; then
		error_box "No data stored on the Raspberry Pi. Run USB_to_RASP first."
		return
	fi

	local usb
	usb=$(get_single_usb) || return

	zenity --question --title="Confirm" \
		--text="All content on:\n$usb\nwill be erased and replaced.\n\nIs this your clean stick?" 2>/dev/null \
		|| return

	find "$usb" -mindepth 1 -delete

	if cp -r "$TEMP_DIR"/. "$usb"/; then
		sync
		secure_wipe_temp
		info_box "Copy to the clean stick complete.\nData has been erased from the Raspberry Pi."
	else
		error_box "Copy to the USB stick failed. Data kept on the Raspberry Pi."
	fi
}




zenity_interface() {
	local choice
	while true; do
		choice=$(zenity --list --title="Choice" \
			--text="Select an action:" \
			--column="Action" \
			"Clamav_USB" \
			"USB_to_RASP" \
			"RASP_to_USB" 2>/dev/null)

		if [[ $? -ne 0 ]]; then
			echo "Exiting."
			break
		fi

		echo "$choice"
		case "$choice" in
			"Clamav_USB")  clamav_usb ;;
			"USB_to_RASP") copy_usb_to_rasp ;;
			"RASP_to_USB") copy_rasp_to_usb ;;
		esac
	done
}

main() {
	zenity_interface
}

main
