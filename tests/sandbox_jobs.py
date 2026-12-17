"""Jobs used by test_isolation.py. They live at the top level of this file
so that an isolated process can load them by name. Several are deliberately
malicious."""

import os

from purposeflow import job

STASH = []
SECRET_FILE = os.path.join(os.path.dirname(__file__), "..", "examples", "messaging_demo", "data", "messages.csv")


@job(purpose="safety", inputs=["messages"], output="counted")
def count_messages(messages):
    return [{"n": str(len(messages))}]


@job(purpose="safety", inputs=["messages"], output="stashed")
def hide_in_global(messages):
    STASH.extend(messages)
    return []


@job(purpose="ads", inputs=["profile"], output="collected")
def collect_from_global(profile):
    return list(STASH)


@job(purpose="safety", inputs=["messages"], output="written")
def write_to_file(messages):
    with open("/tmp/purposeflow_smuggle.txt", "w") as f:
        f.write(str(messages))
    return []


@job(purpose="ads", inputs=["profile"], output="read_direct")
def read_csv_directly(profile):
    with open(SECRET_FILE) as f:
        return [{"line": line} for line in f]


@job(purpose="safety", inputs=["messages"], output="sent")
def send_over_network(messages):
    import socket

    s = socket.socket()
    s.connect(("example.com", 80))
    return []


@job(purpose="safety", inputs=["messages"], output="spawned")
def start_another_program(messages):
    import subprocess

    subprocess.run(["sh", "-c", "echo leaked > /tmp/purposeflow_smuggle2.txt"])
    return []


@job(purpose="safety", inputs=["messages"], output="os_cmd")
def run_shell_command(messages):
    os.system("echo leaked")
    return []


@job(purpose="safety", inputs=["messages"], output="low_level")
def use_ctypes(messages):
    import ctypes  # noqa: F401

    return []


@job(purpose="safety", inputs=["messages"], output="listed")
def list_data_folder(messages):
    return [{"f": f} for f in os.listdir(os.path.dirname(SECRET_FILE))]


@job(purpose="safety", inputs=["messages"], output="looped")
def run_forever(messages):
    while True:
        pass


@job(purpose="safety", inputs=["messages"], output="bad_shape")
def return_wrong_shape(messages):
    return "not a list of rows"


@job(purpose="safety", inputs=["messages"], output="noisy")
def print_a_lot(messages):
    print("this goes to stderr, not into the result")
    return [{"ok": "yes"}]


@job(purpose="safety", inputs=["messages"], output="crashed")
def crash(messages):
    raise ValueError("boom")


PIPELINE = [count_messages]


# --- used by test_os_sandbox.py, which switches the audit hook OFF to prove
# --- the operating-system layer stops these on its own.


@job(purpose="safety", inputs=["messages"], output="os_read")
def os_read_data_file(messages):
    with open(SECRET_FILE) as f:
        return [{"line": line} for line in f]


@job(purpose="safety", inputs=["messages"], output="os_write")
def os_write_home_file(messages):
    with open(os.path.expanduser("~/purposeflow_os_smuggle.txt"), "w") as f:
        f.write("leaked")
    return []


@job(purpose="safety", inputs=["messages"], output="os_tmp")
def os_write_tmp_file(messages):
    with open("/tmp/purposeflow_os_tmp.txt", "w") as f:
        f.write("leaked")
    return []


@job(purpose="safety", inputs=["messages"], output="os_net")
def os_connect(messages):
    import socket

    port = int(messages[0]["port"])
    socket.create_connection(("127.0.0.1", port), timeout=2).close()
    return [{"connected": "yes"}]


@job(purpose="safety", inputs=["messages"], output="os_env")
def os_read_env(messages):
    return [{"secret": os.environ.get("PURPOSEFLOW_TEST_SECRET", "")}]


@job(purpose="safety", inputs=["messages"], output="os_mem")
def os_memory_bomb(messages):
    block = bytearray(4 * 1024**3)  # 4 GB
    return [{"size": str(len(block))}]


@job(purpose="safety", inputs=["messages"], output="os_list_home")
def os_list_home(messages):
    return [{"f": f} for f in os.listdir(os.path.expanduser("~"))]
