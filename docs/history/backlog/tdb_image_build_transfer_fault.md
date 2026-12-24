# TDB-P2: side image build stopped on a broken download and rolled a finished release back (D20261223-03, D20261224-04, D20261225-01)

status: automated_validated · target: 

Cause: the deploy's Packet Analysis image build ended on 'failed to get filesystem from image: unexpected EOF' (a layer download broke off) and Kaniko's image-download-retry did not cover it. Which pull broke (quay.io base or in-cluster registry) cannot be told apart: the message names neither and Kaniko writes it for whichever stage it is unpacking. Releases: D20261223-03, D20261224-04, D20261225-01. Now: the failed Job is started again twice (15 s, 45 s) on a closed list of transfer faults, the failure says IMAGE_TRANSFER_FAULT, and the ship blames nobody (no rollback, revert or fix lane; queued once more).
