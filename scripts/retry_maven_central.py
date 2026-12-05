"""Retry a local build when Maven Central throttles dependency resolution."""
import subprocess
import sys
import time


def build(command):
    lines_since_central = 3
    throttled = False
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        for line in process.stdout:
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
            if b"https://repo.maven.apache.org/maven2/" in line:
                lines_since_central = 0
            else:
                lines_since_central += 1
            throttled |= lines_since_central <= 2 and any(signature in line.lower() for signature in (
                b"status code 429", b"status code: 429", b"status code=429",
                b"429 too many requests", b"429 (too many requests)",
            ))
        return process.wait(), throttled


def run(command):
    for delay in (60, 180, None):
        status, throttled = build(command)
        if status == 0 or not throttled or delay is None:
            return status
        print(f"Maven Central rate limit encountered. Retrying in {delay}s.", flush=True)
        time.sleep(delay)


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
