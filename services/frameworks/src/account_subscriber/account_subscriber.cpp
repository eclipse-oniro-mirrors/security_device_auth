/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "account_subscriber.h"

#include "account_task_manager.h"
#include "common_defs.h"
#include "common_event_support.h"
#include "device_auth.h"
#include "hc_log.h"
#include "json_utils.h"
#include "want.h"
#include "critical_handler.h"
#include "unload_handler.h"
#include "hisysevent_adapter.h"
#include "operation_data_manager.h"

namespace OHOS {
namespace DevAuth {
AccountSubscriber::AccountSubscriber(const EventFwk::CommonEventSubscribeInfo &subscriberInfo,
    const OsAccountEventNotifier &notifier)
    : EventFwk::CommonEventSubscriber(subscriberInfo), notifier_(notifier)
{}

static int32_t AddOsAccountIdInEventData(const EventFwk::CommonEventData &eventData, CJson *out)
{
    std::string action = eventData.GetWant().GetAction();
    int32_t osAccountId = eventData.GetCode();
    if (action == EventFwk::CommonEventSupport::COMMON_EVENT_DISTRIBUTED_ACCOUNT_LOGIN ||
        action == EventFwk::CommonEventSupport::COMMON_EVENT_DISTRIBUTED_ACCOUNT_LOGOUT) {
        osAccountId = eventData.GetWant().GetParams().GetIntParam("userId", DEFAULT_OS_ACCOUNT);
    #ifdef DEVAUTH_ENABLE_OS_ACCOUNT_MULTI_PROFILE
        int32_t subProfileId = eventData.GetWant().GetParams().GetIntParam("subProfileId", DEFAULT_SUB_PROFILE_ID);
        LOGI("[AccountSubscriber]: subProfileId is: %" LOG_PUB "d", subProfileId);
        if (AddIntToJson(out, FIELD_SUB_PROFILE_ID, subProfileId) != HC_SUCCESS) {
            LOGE("[AccountSubscriber]: failed to add subProfileId!");
            return HC_ERR_JSON_ADD;
        }
    #endif
    }
    if (AddIntToJson(out, FIELD_COMMON_EVENT_CODE, osAccountId) != HC_SUCCESS) {
        LOGE("[AccountSubscriber]: Failed to add common event code to json!");
        return HC_ERR_JSON_ADD;
    }
    return HC_SUCCESS;
}

void AccountSubscriber::OnReceiveEvent(const EventFwk::CommonEventData &eventData)
{
    IncreaseCriticalCnt(ADD_ONE);
    ResponseCommonEvent(eventData);
    DecreaseCriticalCnt();
}

static void RecordAndReportCommonEvent(const CJson *cmdParamJson, const std::string &eventType)
{
    int osAccountId = DEFAULT_OS_ACCOUNT;
    (void)GetIntFromJson(cmdParamJson, FIELD_COMMON_EVENT_CODE, &osAccountId);
#ifdef DEV_AUTH_HISYSEVENT_ENABLE
    DevAuthCallEvent eventData;
    eventData.funcName = COMMON_EVENT;
    eventData.osAccountId = osAccountId;
    eventData.callResult = DEFAULT_CALL_RESULT;
    eventData.processCode = PROCESS_COMMON_EVENT;
    eventData.appId = DEFAULT_APPID;
    eventData.credType = DEFAULT_CRED_TYPE;
    eventData.groupType = DEFAULT_GROUP_TYPE;
    eventData.executionTime = DEFAULT_EXECUTION_TIME;
    eventData.extInfo = eventType.c_str();
    DEV_AUTH_REPORT_CALL_EVENT(eventData);
#endif
    if ((eventType != EventFwk::CommonEventSupport::COMMON_EVENT_USER_UNLOCKED) &&
        eventType != EventFwk::CommonEventSupport::COMMON_EVENT_USER_REMOVED &&
        eventType != EventFwk::CommonEventSupport::COMMON_EVENT_DISTRIBUTED_ACCOUNT_LOGIN &&
        eventType != EventFwk::CommonEventSupport::COMMON_EVENT_DISTRIBUTED_ACCOUNT_LOGOUT &&
        eventType != EventFwk::CommonEventSupport::COMMON_EVENT_USER_SWITCHED) {
        return;
    }
    OperationRecord *operation = CreateOperationRecord();
    if (operation == NULL) {
        return;
    }
    CopyHcStringForcibly(&operation->operationInfo, eventType.c_str());
    CopyHcStringForcibly(&operation->function, COMMON_EVENT);
    CopyHcStringForcibly(&operation->caller, DEFAULT_APPID);
    operation->operationType = OPERATION_COMMON_EVENT;
    RecordOperationData(osAccountId, operation);
    DestroyOperationRecord(operation);
}

#ifdef DEVAUTH_ENABLE_OS_ACCOUNT_MULTI_PROFILE
static void HandleSubProfileEvent(const OsAccountEventNotifier &notifier, const std::string &action,
    const OHOS::AAFwk::Want& want)
{
    if (action == EventFwk::CommonEventSupport::COMMON_EVENT_OS_ACCOUNT_SUB_PROFILE_SWITCHED) {
        int32_t osAccountId = want.GetParams().GetIntParam("userId", DEFAULT_OS_ACCOUNT);
        int32_t fromSubProfileId = want.GetParams().GetIntParam("fromSubProfileId", DEFAULT_SUB_PROFILE_ID);
        int32_t toSubProfileId = want.GetParams().GetIntParam("toSubProfileId", DEFAULT_SUB_PROFILE_ID);
        LOGI("[AccountSubscriber]: osAccountId: %" LOG_PUB "d, fromSubProfileId: %" LOG_PUB "d, "
            "toSubProfileId: %" LOG_PUB "d.", osAccountId, fromSubProfileId, toSubProfileId);
        notifier.notifySubProfileSwitched(osAccountId, fromSubProfileId, toSubProfileId);
    } else {
        int32_t osAccountId = want.GetParams().GetIntParam("userId", DEFAULT_OS_ACCOUNT);
        int32_t subProfileId = want.GetParams().GetIntParam("subProfileId", DEFAULT_SUB_PROFILE_ID);
        LOGI("[AccountSubscriber]: osAccountId: %" LOG_PUB "d, subProfileId: %" LOG_PUB "d.",
            osAccountId, subProfileId);
        notifier.notifySubProfileDeleted(osAccountId, subProfileId);
    }
}
#endif

void AccountSubscriber::ResponseCommonEvent(const EventFwk::CommonEventData &eventData)
{
    DelayUnload();
    const OHOS::AAFwk::Want& want = eventData.GetWant();
    std::string action = want.GetAction();
    LOGI("[AccountSubscriber]: OnReceiveEvent action: %" LOG_PUB "s.", action.c_str());
#ifdef DEVAUTH_ENABLE_OS_ACCOUNT_MULTI_PROFILE
    if (action == EventFwk::CommonEventSupport::COMMON_EVENT_OS_ACCOUNT_SUB_PROFILE_SWITCHED ||
        action == EventFwk::CommonEventSupport::COMMON_EVENT_OS_ACCOUNT_SUB_PROFILE_DELETED) {
        HandleSubProfileEvent(notifier_, action, want);
        return;
    }
#endif
    if (action == EventFwk::CommonEventSupport::COMMON_EVENT_USER_UNLOCKED) {
        LOGI("[AccountSubscriber]: user unlocked, userId: %" LOG_PUB "d.", eventData.GetCode());
        notifier_.notifyOsAccountUnlocked(eventData.GetCode());
    } else if (action == EventFwk::CommonEventSupport::COMMON_EVENT_USER_REMOVED) {
        LOGI("[AccountSubscriber]: user removed, userId: %" LOG_PUB "d.", eventData.GetCode());
        notifier_.notifyOsAccountRemoved(eventData.GetCode());
    } else if (action == EventFwk::CommonEventSupport::COMMON_EVENT_USER_SWITCHED) {
        LOGI("[AccountSubscriber]: user switch, userId: %" LOG_PUB "d.", eventData.GetCode());
    } else if (action == EventFwk::CommonEventSupport::COMMON_EVENT_DISTRIBUTED_ACCOUNT_LOGIN ||
        action == EventFwk::CommonEventSupport::COMMON_EVENT_DISTRIBUTED_ACCOUNT_LOGOUT) {
        LOGI("[AccountSubscriber]: account state change, userId: %" LOG_PUB "d.",
            want.GetParams().GetIntParam("userId", DEFAULT_OS_ACCOUNT));
    } else {
        LOGI("[AccountSubscriber]: receive other event.");
    }
    CJson *cmdParamJson = CreateJson();
    if (cmdParamJson == nullptr) {
        LOGE("[AccountSubscriber]: Failed to create cmd params json!");
        return;
    }
    if (AddStringToJson(cmdParamJson, FIELD_COMMON_EVENT_NAME, action.c_str()) != HC_SUCCESS) {
        LOGE("[AccountSubscriber]: Failed to add common event name to json!");
        FreeJson(cmdParamJson);
        return;
    }
    if (AddOsAccountIdInEventData(eventData, cmdParamJson) != HC_SUCCESS) {
        LOGE("[AccountSubscriber]: Failed to add common event code to json!");
        FreeJson(cmdParamJson);
        return;
    }
    int32_t res = ExecuteAccountAuthCmd(DEFAULT_OS_ACCOUNT, HANDLE_COMMON_EVENT, cmdParamJson, nullptr);
    RecordAndReportCommonEvent(cmdParamJson, action);
    FreeJson(cmdParamJson);
    LOGI("[AccountSubscriber]: handle common event res: %" LOG_PUB "d", res);
}

}  // namespace DevAuth
}  // namespace OHOS
