# Public synthetic certificate key

`scsi-cert-test-key.pem` was generated specifically for the synthetic LogLens
regression cases. It is intentionally published test material and does not
identify any real system. Fixed RSA signing makes the generated certificates and
archives reproducible. It must never be used for a real deployment or identity.
The generator copies it only into a temporary signing workspace, cleans that
workspace, and never puts the key into a log bundle.
