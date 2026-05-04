import subprocess
import re

def get_simulation_features(vfile, tbfile):

    subprocess.run(f"iverilog -o sim {vfile} {tbfile}", shell=True)
    result = subprocess.check_output("vvp sim", shell=True).decode()

    match = re.search(r'TOGGLE=(\d+)', result)

    toggle = int(match.group(1)) if match else 0

    return {
        "toggle_activity": toggle
    }