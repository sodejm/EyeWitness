EyeWitness
======

EyeWitness is designed to take screenshots of websites, RDP services, and open VNC servers, provide some server header info, and identify default credentials if possible.

EyeWitness is designed to run on Kali Linux. It will auto detect the file you give it with the -f flag as either being a text file with URLs on each new line, nmap xml output, or nessus xml output.  The -t (timeout) flag is completely optional, and lets you provide the max time to wait when trying to render and screenshot a web page.

A complete usage guide which documents EyeWitness features and its typical use cases is available here - https://www.christophertruncer.com/eyewitness-usage-guide/

###### Supported Linux Distros:
* Kali Linux
* Debian 7+ (at least stable, looking into testing) (Thanks to @themightyshiv)


**E-Mail:** EyeWitness [@] christophertruncer [dot] com

### Setup:
1. Navigate into the setup directory
2. Run the setup.sh script

### Usage:
```bash
./EyeWitness.py -f filename -t optionaltimeout --open (Optional)
```

### Examples:
```bash
./EyeWitness -f urls.txt --web

./EyeWitness -x urls.xml -t 8 --headless

./EyeWitness -f rdp.txt --rdp
```

### Software bill of materials

[`sbom.cdx.json`](sbom.cdx.json) is the CycloneDX 1.6 inventory for this source
checkout. It records the dependencies named by the legacy installer and
Dockerfile, selected runtime imports, and third-party browser assets. Bundled
files have SHA-256 hashes. Entries omit the version when the available evidence
does not identify one.

The composition is incomplete. The repository has no dependency lockfile, and
the Dockerfile uses an unpinned base image and clones an unpinned upstream
EyeWitness checkout. The inventory covers the declarations in this repository
and the files it ships. Resolved transitive dependencies, installed OS or
browser contents, and the built container require a separate inventory.

When changing a tracked source, build input, or bundled file, review the dependency
impact and update `scripts/sbom-inputs.json` with the resulting component changes
and input hashes. Use `shasum -a 256 <path>` to calculate each reviewed hash.
Stage new or deleted inputs so Git includes the changes in the inventory check.
With Git and Python 3, regenerate and verify the SBOM from the checkout root.

```sh
python3 scripts/sbom.py
python3 scripts/sbom.py --check
```

The `cyclonedx-sbom` check fails for a missing SBOM, stale output, or unreviewed
changes to a tracked input. Regeneration and verification work without running
the installer or downloading dependencies.

### Docker
Now you can execute EyeWitness in a docker container and prevent you from install unnecessary dependencies in your host machine.

**Note:** execute *docker run* with the folder path in the host which hold your results (**/path/to/results**)  
**Note2:** in case you want to scan urls from a file, make sure you put it in the volume folder (if you put *urls.txt* in */path/to/results*, then the argument should be *-f /tmp/EyeWitness/urls.txt*)

##### Usage
```bash
docker build --build-arg user=$USER --tag eyewitness .
docker run \
    --rm \
    -it \
    -e DISPLAY=$DISPLAY \                   # optional flag in order to use vnc protocol
    -v /tmp/.X11-unix:/tmp/.X11-unix \      # optional flag in order to use vnc protocol
    -v /path/to/results:/tmp/EyeWitness \
    eyewitness \
    EyeWitness_flags_and_input
```

##### Example #1 - headless capturing
```bash
docker run \
    --rm \
    -it \
    -v ~/EyeWitness:/tmp/EyeWitness \
    eyewitness \
    --single http://www.google.com
    --headless
```

##### Example #2 - vnc capturing
```bash
docker run \
    --rm \
    -it \
    -e DISPLAY=$DISPLAY \
    -v /tmp/.X11-unix:/tmp/.X11-unix \
    -v ~/EyeWitness:/tmp/EyeWitness \
    eyewitness \
    -f /tmp/EyeWitness/urls.txt
    --vnc
```

###### Call to Action:
I'd love for EyeWitness to identify more default credentials of various web applications.  
As you find a device which utilizes default credentials, please e-mail me the source code of the index page and the default creds so I can add it in to EyeWitness!
