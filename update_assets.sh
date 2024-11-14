mkdir -p assets;
date -u +"%Y-%m-%d %H:%M:%S UTC" > assets/updated_at.txt;
curl -s "https://api.trustedservices.intel.com/sgx/certification/v4/qe/identity" -o assets/qe_identity.json &
curl -s "https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem" -o assets/RootCA.pem &
curl -s "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der" -o assets/RootCACRL.pem &
curl -s "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der" -o assets/ProcessorCACRL.der &
curl -s "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=00A067110000" -o assets/TCB_00A067110000.json &