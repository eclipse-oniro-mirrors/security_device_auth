/*
 * Copyright (C) 2023 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "huks_adapter_diff_impl.h"
#if defined(DEV_AUTH_USE_OPENSSL_HASH_TO_POINT) || \
    !defined(DEV_AUTH_USE_MBEDTLS_HASH_TO_POINT)
#include "crypto_hash_to_point.h"
#else
#include "mbedtls_ec_adapter.h"
#endif
#include "hal_error.h"
#include "hc_log.h"
#include "hks_api.h"
#include "hks_type.h"

int32_t InitHks(void)
{
    LOGI("[HUKS]: HksInitialize enter.");
    int32_t res = HksInitialize();
    LOGI("[HUKS]: HksInitialize quit. [Res]: %" LOG_PUB "d", res);
    if (res != HKS_SUCCESS) {
        LOGE("[HUKS]: HksInitialize fail. [Res]: %" LOG_PUB "d", res);
    }
    return res;
}

int32_t HashToPointX25519(const Uint8Buff *hash, Uint8Buff *outEcPoint)
{
#if defined(DEV_AUTH_USE_OPENSSL_HASH_TO_POINT) || \
    !defined(DEV_AUTH_USE_MBEDTLS_HASH_TO_POINT)
    struct HksBlob hashBlob = { hash->length, hash->val };
    struct HksBlob pointBlob = { outEcPoint->length, outEcPoint->val };

    int32_t res = OpensslHashToPoint(&hashBlob, &pointBlob);
    if (res != HAL_SUCCESS || pointBlob.size != SHA256_LEN) {
        LOGE("HashToPoint for x25519 failed, res: %" LOG_PUB "d", res);
        return HAL_FAILED;
    }

    return HAL_SUCCESS;
#else
    int32_t res = MbedtlsHashToPoint25519(hash, outEcPoint);
    if (res != HAL_SUCCESS) {
        LOGE("HashToPoint for x25519 with mbedtls failed, res: %" LOG_PUB "d", res);
    }
    return res;
#endif
}