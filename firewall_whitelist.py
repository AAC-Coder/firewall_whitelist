# firewall_whitelist.py
import os
import sys
import subprocess
import ctypes
import uuid

def is_admin():
    """Check if the script is running with administrator privileges"""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception as e:
        print(f"Error checking admin rights: {e}")
        return False

def find_python_executable():
    """Find the Python executable path with better detection"""
    python_exe = sys.executable
    if python_exe and os.path.exists(python_exe):
        return python_exe
    
    # Common Python installation locations
    common_paths = []
    
    # Check environment variables
    for env_var in ['PYTHONHOME', 'PYTHONEXECUTABLE']:
        if os.environ.get(env_var):
            potential_path = os.path.join(os.environ[env_var], 'python.exe')
            if os.path.exists(potential_path):
                return potential_path
    
    # Check common install locations
    program_dirs = [
        os.environ.get('PROGRAMFILES', 'C:\\Program Files'),
        os.environ.get('PROGRAMFILES(X86)', 'C:\\Program Files (x86)'),
        os.environ.get('LOCALAPPDATA', '')
    ]
    
    for program_dir in program_dirs:
        if program_dir:
            # Look for Python installations
            python_patterns = [
                os.path.join(program_dir, 'Python*', 'python.exe'),
                os.path.join(program_dir, 'Python*', 'Python*', 'python.exe'),
            ]
            
            # This would need glob expansion, but for simplicity:
            common_paths.extend([
                os.path.join(program_dir, 'Python', 'python.exe'),
                os.path.join(program_dir, 'Python39', 'python.exe'),
                os.path.join(program_dir, 'Python310', 'python.exe'),
                os.path.join(program_dir, 'Python311', 'python.exe'),
                os.path.join(program_dir, 'Python312', 'python.exe'),
            ])
    
    # Check AppData for user installations
    local_appdata = os.environ.get('LOCALAPPDATA', '')
    if local_appdata:
        common_paths.extend([
            os.path.join(local_appdata, 'Programs', 'Python', 'Python39', 'python.exe'),
            os.path.join(local_appdata, 'Programs', 'Python', 'Python310', 'python.exe'),
            os.path.join(local_appdata, 'Programs', 'Python', 'Python311', 'python.exe'),
            os.path.join(local_appdata, 'Programs', 'Python', 'Python312', 'python.exe'),
        ])
    
    for path in common_paths:
        if os.path.exists(path):
            return path
    
    return None

def firewall_rule_exists(rule_name):
    """Check if a firewall rule already exists"""
    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
            capture_output=True, 
            text=True, 
            shell=True
        )
        return result.returncode == 0
    except Exception:
        return False

def add_firewall_rule(rule_name, program_path, direction="in"):
    """Add a Windows Firewall rule with better error handling"""
    
    if not os.path.exists(program_path):
        print(f"❌ Error: Program '{program_path}' not found!")
        return False
    
    # Check if rule already exists
    if firewall_rule_exists(rule_name):
        print(f"⚠️  Firewall rule '{rule_name}' already exists")
        return True
    
    try:
        # Create firewall rule using netsh
        command = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            f"dir={direction}",
            "action=allow",
            f"program={program_path}",
            "enable=yes",
            "profile=any"
        ]
        
        result = subprocess.run(command, capture_output=True, text=True, shell=True)
        
        if result.returncode == 0:
            print(f"✅ Successfully added firewall rule: {rule_name}")
            return True
        else:
            error_msg = result.stderr.lower()
            if "access is denied" in error_msg:
                print("❌ Access denied. Please run as Administrator.")
            elif "already exists" in error_msg:
                print(f"⚠️  Rule '{rule_name}' already exists")
                return True
            else:
                print(f"❌ Failed to add firewall rule: {result.stderr}")
            return False
            
    except Exception as e:
        print(f"❌ Error creating firewall rule: {e}")
        return False

def remove_firewall_rule(rule_name):
    """Remove a specific firewall rule"""
    try:
        command = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
        result = subprocess.run(command, capture_output=True, text=True, shell=True)
        
        if result.returncode == 0:
            print(f"✅ Removed firewall rule: {rule_name}")
            return True
        else:
            print(f"⚠️  Could not remove rule '{rule_name}': {result.stderr}")
            return False
            
    except Exception as e:
        print(f"Error removing rule: {e}")
        return False

def list_python_firewall_rules():
    """List all Python-related firewall rules"""
    try:
        command = ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"]
        result = subprocess.run(command, capture_output=True, text=True, shell=True)
        
        if result.returncode == 0:
            lines = result.stdout.split('\n')
            python_rules = []
            current_rule = {}
            
            for line in lines:
                line = line.strip()
                if line.startswith('Rule Name:'):
                    if current_rule:
                        python_rules.append(current_rule)
                    current_rule = {'name': line.replace('Rule Name:', '').strip()}
                elif line.startswith('Enabled:') and current_rule:
                    current_rule['enabled'] = line.replace('Enabled:', '').strip()
                elif line.startswith('Direction:') and current_rule:
                    current_rule['direction'] = line.replace('Direction:', '').strip()
                elif line.startswith('Program:') and current_rule:
                    current_rule['program'] = line.replace('Program:', '').strip()
            
            if current_rule:
                python_rules.append(current_rule)
            
            # Filter for Python rules
            python_rules = [rule for rule in python_rules 
                          if 'python' in rule.get('program', '').lower() 
                          or 'python' in rule.get('name', '').lower()]
            
            print("📋 Python-related Firewall Rules:")
            if python_rules:
                for rule in python_rules:
                    status = "✅ Enabled" if rule.get('enabled') == 'Yes' else "❌ Disabled"
                    print(f"  - {rule['name']} ({rule.get('direction', 'Unknown')}) - {status}")
            else:
                print("  No Python-related firewall rules found")
                
        else:
            print(f"❌ Failed to list firewall rules: {result.stderr}")
            
    except Exception as e:
        print(f"Error listing firewall rules: {e}")

if __name__ == "__main__":
    if not is_admin():
        print("❌ This script requires Administrator privileges!")
        print("\nHow to run as Administrator:")
        print("1. Right-click Command Prompt or PowerShell")
        print("2. Select 'Run as administrator'")
        print("3. Navigate to this script and run: python firewall_whitelist.py")
        sys.exit(1)
    
    print("🔥 Windows Firewall Python Whitelist Tool")
    print("=" * 50)
    
    # Find Python executable
    python_exe = find_python_executable()
    if not python_exe:
        print("❌ Could not automatically find python.exe")
        python_exe = input("Please enter the full path to python.exe: ").strip()
        if not python_exe:
            print("No path provided. Exiting.")
            sys.exit(1)
    
    if not os.path.exists(python_exe):
        print(f"❌ Python executable not found at: {python_exe}")
        sys.exit(1)
    
    print(f"Python executable: {python_exe}")
    
    # Generate unique rule names to avoid conflicts
    base_rule_name = f"Python Development {os.path.basename(python_exe)}"
    inbound_rule = f"{base_rule_name} - Inbound"
    outbound_rule = f"{base_rule_name} - Outbound"
    
    print(f"\nWill create firewall rules:")
    print(f"  - {inbound_rule}")
    print(f"  - {outbound_rule}")
    
    # Show current Python rules first
    print("\nCurrent Python firewall rules:")
    list_python_firewall_rules()
    
    confirm = input(f"\nCreate these firewall rules? (yes/NO): ")
    
    if confirm.lower() == 'yes':
        print("\nCreating firewall rules...")
        
        success_count = 0
        if add_firewall_rule(inbound_rule, python_exe, "in"):
            success_count += 1
        
        if add_firewall_rule(outbound_rule, python_exe, "out"):
            success_count += 1
        
        if success_count == 2:
            print("\n✅ Both firewall rules created successfully!")
        elif success_count == 1:
            print("\n⚠️  One firewall rule was created, but the other failed")
        else:
            print("\n❌ Failed to create firewall rules")
        
        print("\nUpdated Python firewall rules:")
        list_python_firewall_rules()
        
        print(f"\nTo remove these rules later, run:")
        print(f'netsh advfirewall firewall delete rule name="{inbound_rule}"')
        print(f'netsh advfirewall firewall delete rule name="{outbound_rule}"')
        
    else:
        print("Operation cancelled.")
