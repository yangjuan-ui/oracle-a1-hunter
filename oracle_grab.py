#!/usr/bin/env python3
"""Oracle Always Free A1 capacity hunter using the official OCI Python SDK.

Runs for up to RUN_SECONDS, one attempt at least 60s apart, alternating
2 OCPU/12GB and 1 OCPU/6GB, rotating availability domains serially.
Checks for an existing oracle-free-1 before every attempt. Exits 0 on
capacity-only failure or success, 1 on auth/quota/billing errors.

Environment: OCI_TENANCY, OCI_USER, OCI_FINGERPRINT, OCI_REGION,
OCI_KEY_FILE (path to private key PEM), SSH_PUBLIC_KEY.
"""
import os
import sys
import time
from datetime import datetime, timezone

import oci

RUN_SECONDS = int(os.environ.get("RUN_SECONDS", "3500"))
SHAPES = [(2, 12), (1, 6)]


def log(msg):
    print(f"{datetime.now(timezone.utc).isoformat()} {msg}", flush=True)


def main():
    config = {
        "user": os.environ["OCI_USER"],
        "key_file": os.environ["OCI_KEY_FILE"],
        "fingerprint": os.environ["OCI_FINGERPRINT"],
        "tenancy": os.environ["OCI_TENANCY"],
        "region": os.environ.get("OCI_REGION", "us-chicago-1"),
    }
    oci.config.validate_config(config)
    tenancy = config["tenancy"]
    identity = oci.identity.IdentityClient(config)
    compute = oci.core.ComputeClient(config)
    network = oci.core.VirtualNetworkClient(config)

    ads = sorted(
        a.name for a in identity.list_availability_domains(tenancy).data
    )
    images = compute.list_images(
        tenancy,
        operating_system="Canonical Ubuntu",
        operating_system_version="24.04",
        shape="VM.Standard.A1.Flex",
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data
    image = next(
        (i for i in images if "aarch64" in (i.display_name or "")), images[0]
    )
    subnets = network.list_subnets(tenancy).data
    subnet = next(
        (s for s in subnets if s.display_name == "subnet-oracle-free"),
        next(s for s in subnets if not s.prohibit_public_ip_on_vnic),
    )
    log(f"ADs={len(ads)} image={image.display_name} subnet={subnet.display_name}")

    deadline = time.time() + RUN_SECONDS
    attempt = 0
    while time.time() < deadline:
        slot = int(time.time() // 60) + attempt
        ocpus, memory = SHAPES[slot % 2]
        ad = ads[slot % len(ads)]
        started = time.time()
        try:
            existing = [
                i
                for i in compute.list_instances(tenancy).data
                if i.display_name == "oracle-free-1"
                and i.lifecycle_state not in ("TERMINATED", "TERMINATING")
            ]
            if existing:
                inst = existing[0]
                log(
                    f"SUCCESS already exists state={inst.lifecycle_state} "
                    f"ad={inst.availability_domain} shape={inst.shape}"
                )
                return 0
            details = oci.core.models.LaunchInstanceDetails(
                compartment_id=tenancy,
                availability_domain=ad,
                display_name="oracle-free-1",
                shape="VM.Standard.A1.Flex",
                shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                    ocpus=ocpus, memory_in_gbs=memory
                ),
                source_details=oci.core.models.InstanceSourceViaImageDetails(
                    image_id=image.id, boot_volume_size_in_gbs=50
                ),
                create_vnic_details=oci.core.models.CreateVnicDetails(
                    subnet_id=subnet.id, assign_public_ip=True
                ),
                metadata={"ssh_authorized_keys": os.environ["SSH_PUBLIC_KEY"]},
            )
            inst = compute.launch_instance(details).data
            log(f"SUCCESS created id={inst.id} ad={ad} {ocpus}/{memory}")
            return 0
        except oci.exceptions.ServiceError as e:
            text = f"{e.code} {e.message}".lower()
            if "out of capacity" in text or "out of host capacity" in text:
                log(f"attempt {attempt + 1} {ad} {ocpus}/{memory} out of capacity")
            elif e.status == 429 or "too many requests" in text:
                log("rate limited; sleeping 180s")
                time.sleep(180)
            else:
                log(f"FATAL HTTP {e.status} {e.code}: {e.message}")
                return 1
        attempt += 1
        wait = 60 - (time.time() - started)
        if wait > 0 and time.time() + wait < deadline:
            time.sleep(wait)
    log(f"run finished, {attempt} attempts, all capacity; restarting")
    return 0


if __name__ == "__main__":
    sys.exit(main())
