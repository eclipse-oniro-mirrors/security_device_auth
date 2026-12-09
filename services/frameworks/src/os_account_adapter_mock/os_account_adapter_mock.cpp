/*
 * Copyright (C) 2022-2023 Huawei Device Co., Ltd.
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

#include "os_account_adapter.h"
#include "device_auth.h"
#include "device_auth_defines.h"

int32_t DevAuthGetRealOsAccountLocalId(int32_t inputId)
{
    (void)inputId;
    return DEFAULT_OS_ACCOUNT;
}

bool CheckIsForegroundOsAccountId(int32_t osAccountId)
{
    (void)osAccountId;
    return true;
}

bool IsOsAccountUnlocked(int32_t osAccountId)
{
    (void)osAccountId;
    return true;
}

void AddOsAccountEventCallback(EventCallbackId callbackId, OsAccountCallbackFunc unlockFunc,
    OsAccountCallbackFunc removeFunc)
{
    (void)callbackId;
    (void)unlockFunc;
    (void)removeFunc;
}

void RemoveOsAccountEventCallback(EventCallbackId callbackId)
{
    (void)callbackId;
}

void InitOsAccountAdapter(void) {}

void SubscribeSystemAbility(void) {}

void UnSubscribeAll(void) {}

void DestroyOsAccountAdapter(void) {}

int32_t GetAllOsAccountIds(int32_t **osAccountIds, uint32_t *size)
{
    (void)osAccountIds;
    (void)size;
    return HC_ERR_NOT_SUPPORT;
}

bool IsOsAccountSupported(void)
{
    return false;
}

int32_t GetCurrentActiveOsAccountId(void)
{
    return DEFAULT_OS_ACCOUNT;
}

#ifdef DEVAUTH_ENABLE_OS_ACCOUNT_MULTI_PROFILE
void NotifySubProfileSwitched(int32_t osAccountId, int32_t fromSubProfileId, int32_t toSubProfileId)
{
    (void)osAccountId;
    (void)fromSubProfileId;
    (void)toSubProfileId;
}

void NotifySubProfileDeleted(int32_t osAccountId, int32_t subProfileId)
{
    (void)osAccountId;
    (void)subProfileId;
}

void SetProfileDeleteCallbackForGroup(ProfileDeleteCallback callback)
{
    (void)callback;
}

void SetProfileDeleteCallbackForCred(ProfileDeleteCallback callback)
{
    (void)callback;
}

void SetProfileSwitchedCallbackForGroup(ProfileSwitchedCallback callback)
{
    (void)callback;
}

void SetGroupRelationChangeCallback(GroupRelationChangeCallback callback)
{
    (void)callback;
}

void SetCredRelationChangeCallback(CredRelationChangeCallback callback)
{
    (void)callback;
}

int32_t GetSubProfileIdFromParams(int32_t osAccountId, const CJson *params, int32_t *retSubProfileId)
{
    (void)osAccountId;
    (void)params;
    (void)retSubProfileId;
}
#endif