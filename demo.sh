#!/usr/bin/env bash
# Runs every feature once. Use it to take screenshots:  bash demo.sh | tee demo_output.txt
cd "$(dirname "$0")"
run() {
  echo; printf '$ python3 cryptoutil.py'
  for a in "$@"; do case "$a" in *" "*|*'!'*) printf ' "%s"' "$a";; *) printf ' %s' "$a";; esac; done
  echo; python3 cryptoutil.py "$@"
}

echo "hello CodeNova" > sample.txt
run hash --text abc
run hash --file sample.txt --algo sha512
run salt --bytes 16
run pbkdf2 --password "correct horse battery" --iterations 600000
run hmac --key sharedsecret --text "pay 100"
TAG=$(python3 -c "import cryptoutil as c; print(c.make_hmac('sharedsecret', b'pay 100'))")
run hmac --key sharedsecret --text "pay 100" --verify "$TAG"
run hmac --key sharedsecret --text "pay 900" --verify "$TAG"
SUM=$(python3 cryptoutil.py hash --file sample.txt | tail -1 | tr -d ' ')
run verify --file sample.txt --checksum "$SUM"
run verify --file sample.txt --checksum 0000000000000000000000000000000000000000000000000000000000000000
run avalanche --a hello --b hellp
run benchmark
REC=$(python3 cryptoutil.py hash-password --password "S3cure!pass" | tail -1 | tr -d ' ')
echo; echo "stored record: $REC"
run check-password --password "S3cure!pass" --stored "$REC"
run check-password --password "wrong-guess" --stored "$REC"

rm -rf demo_folder && mkdir -p demo_folder/docs
echo "alpha" > demo_folder/a.txt; echo "beta" > demo_folder/docs/b.txt
run manifest --dir demo_folder --out demo.sha256
run check-manifest --dir demo_folder --manifest demo.sha256
echo "tampered!" > demo_folder/a.txt; echo "gamma" > demo_folder/new.txt; rm demo_folder/docs/b.txt
run check-manifest --dir demo_folder --manifest demo.sha256
rm -rf demo_folder demo.sha256
