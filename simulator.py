import os
import sys
import time
import argparse
import random
import string

# Honeypot directory path (default is relative)
HONEYPOT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "honeypot")

# Mock database of realistic file types
SAMPLE_TEXTS = [
    "Annual Financial Report. This document contains highly confidential details about our quarterly performance.",
    "Resume - John Doe. Experienced software engineer specializing in python development and system automation.",
    "Recipe for chocolate chip cookies. Ingredients: flour, sugar, butter, chocolate chips, vanilla extract, eggs, baking soda.",
    "Meeting minutes. Discussed the upcoming product launch, deployment strategies, and security protocols.",
    "System architectures overview. Standard client-server mapping, DMZ setup, load balancing guidelines, and storage layouts."
]

def ensure_honeypot_exists():
    if not os.path.exists(HONEYPOT_DIR):
        os.makedirs(HONEYPOT_DIR)
        print(f"[+] Created honeypot directory at: {HONEYPOT_DIR}")

def populate():
    ensure_honeypot_exists()
    print("[*] Populating honeypot directory with clean files...")
    
    extensions = [".docx", ".xlsx", ".txt", ".pdf", ".jpg"]
    
    # Create 20 mock files
    for i in range(1, 21):
        ext = extensions[(i - 1) % len(extensions)]
        filename = f"document_0{i}{ext}" if i < 10 else f"document_{i}{ext}"
        filepath = os.path.join(HONEYPOT_DIR, filename)
        
        # Populate with low-entropy readable content
        content = f"ID: {i}\n" + random.choice(SAMPLE_TEXTS) + "\n" + ("Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 3)
        
        try:
            with open(filepath, "w") as f:
                f.write(content)
            print(f"  [+] Created: {filename} (Low Entropy)")
        except Exception as e:
            print(f"  [-] Failed to create {filename}: {e}")
            
    print("[+] Honeypot populated successfully.")

def attack_rename():
    ensure_honeypot_exists()
    print("[*] Simulating ransomware attack: Suspicious Renames...")
    files = [f for f in os.listdir(HONEYPOT_DIR) if os.path.isfile(os.path.join(HONEYPOT_DIR, f))]
    
    if not files:
        print("[-] Honeypot is empty. Run with --populate first!")
        return

    # High velocity rename
    count = 0
    for filename in files:
        if filename.endswith(('.locked', '.encrypted', '.crypt')):
            continue # Skip already renamed
            
        old_path = os.path.join(HONEYPOT_DIR, filename)
        new_path = os.path.join(HONEYPOT_DIR, filename + ".locked")
        
        try:
            os.rename(old_path, new_path)
            print(f"  [>] Renamed: {filename} -> {filename}.locked")
            count += 1
            # Fast velocity (little to no sleep)
            time.sleep(0.1)
        except Exception as e:
            print(f"  [-] Rename failed for {filename}: {e}")
            
        if count >= 12:
            break
            
    print(f"[+] Finished rename attack simulator. Renamed {count} files.")

def attack_encrypt():
    ensure_honeypot_exists()
    print("[*] Simulating ransomware attack: High-Entropy Encryptions...")
    files = [f for f in os.listdir(HONEYPOT_DIR) if os.path.isfile(os.path.join(HONEYPOT_DIR, f))]
    
    if not files:
        print("[-] Honeypot is empty. Run with --populate first!")
        return

    # High velocity write of high-entropy bytes (random bytes)
    count = 0
    for filename in files:
        # Avoid double corrupting already encrypted simulation files
        if filename.endswith(".locked"):
            continue
            
        filepath = os.path.join(HONEYPOT_DIR, filename)
        
        try:
            # Overwrite file with high entropy bytes
            file_size = os.path.getsize(filepath) if os.path.exists(filepath) else 1024
            random_bytes = os.urandom(max(file_size, 512))
            
            with open(filepath, "wb") as f:
                f.write(random_bytes)
                
            print(f"  [#] Overwrote with random bytes (High Entropy): {filename}")
            count += 1
            time.sleep(0.05) # fast writes
        except Exception as e:
            print(f"  [-] Encryption failed for {filename}: {e}")
            
        if count >= 12:
            break
            
    print(f"[+] Finished encryption attack simulator. Overwrote {count} files.")

def attack_note():
    ensure_honeypot_exists()
    print("[*] Simulating ransomware attack: Ransom Note Drop...")
    filepath = os.path.join(HONEYPOT_DIR, "README.txt")
    
    note_content = """
===================================================================
!!! YOUR FILES HAVE BEEN ENCRYPTED !!!
===================================================================
All your documents, photos, databases, and other important files 
have been encrypted with a strong cryptographic key. 

Do not attempt to decrypt them yourself. Doing so will corrupt them.
To retrieve your files, send 1.5 BTC to the following address:
bc1qxy2kg3ut78dh39n290cn40fmx8392ns7sw51x

You have 48 hours to complete the payment.
===================================================================
"""
    try:
        with open(filepath, "w") as f:
            f.write(note_content.strip())
        print("[+] Dropped ransom note: README.txt")
    except Exception as e:
        print(f"[-] Failed to drop ransom note: {e}")

def clean():
    ensure_honeypot_exists()
    print("[*] Cleaning honeypot directory...")
    files = os.listdir(HONEYPOT_DIR)
    
    count = 0
    for filename in files:
        filepath = os.path.join(HONEYPOT_DIR, filename)
        try:
            if os.path.isfile(filepath):
                os.remove(filepath)
                count += 1
        except Exception as e:
            print(f"  [-] Failed to remove {filename}: {e}")
            
    print(f"[+] Cleaned honeypot directory. Removed {count} files.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Benign Ransomware Attack Simulator for Project 12")
    parser.add_argument("--populate", action="store_true", help="Populate honeypot directory with fake target documents")
    parser.add_argument("--attack-rename", action="store_true", help="Simulate high-velocity rename attacks")
    parser.add_argument("--attack-encrypt", action="store_true", help="Simulate file encryption (high-entropy write) attacks")
    parser.add_argument("--attack-note", action="store_true", help="Simulate dropping a ransom note file")
    parser.add_argument("--attack-all", action="store_true", help="Simulate a full attack sequence (populate + encrypt + rename + note)")
    parser.add_argument("--clean", action="store_true", help="Clear all files from the honeypot directory")
    
    args = parser.parse_args()
    
    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(0)
        
    if args.clean:
        clean()
        
    if args.populate:
        populate()
        
    if args.attack_rename:
        attack_rename()
        
    if args.attack_encrypt:
        attack_encrypt()
        
    if args.attack_note:
        attack_note()
        
    if args.attack_all:
        clean()
        populate()
        time.sleep(2)
        print("\n--- BEGIN SIMULATED ATTACK SEQUENCE ---")
        attack_encrypt()
        time.sleep(1)
        attack_rename()
        time.sleep(1)
        attack_note()
        print("--- END SIMULATED ATTACK SEQUENCE ---")
