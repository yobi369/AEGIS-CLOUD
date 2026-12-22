from aegis_cloud.tpm2_kms import TpmBlobKmsProvider, TpmKmsEnvelopeCipher
from aegis_cloud.tpm2_kms_envelope import TpmBlobKmsProvider as ProviderProtocol
from aegis_cloud.tpm2_kms_envelope import TpmKmsEnvelopeCipher as EnvelopeCipher


def test_public_kms_api_exports_envelope_contract() -> None:
    assert TpmBlobKmsProvider is ProviderProtocol
    assert TpmKmsEnvelopeCipher is EnvelopeCipher
