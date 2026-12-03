package org.miga.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AdminPortOutcomeTest {
    private fun answer(state: String, reply: JSONObject) = JSONObject().put("state", state).put("reply", reply)

    private fun error(reason: String) = JSONObject().put("status", "error").put("reason", reason)

    @Test fun conflictShowsOnlyServerPortsAndTotalCount() {
        val message = portOperationMessage(PortOperation.CHECK, answer("failed",
            error("conflict").put("ports", JSONArray(listOf(15001, 15002, 15003))).put("count", 5)))!!
        assertTrue(message, message.contains("15001, 15002, 15003"))
        assertTrue(message, message.contains("и ещё 2"))
        assertTrue(message, message.contains("Всего конфликтов: 5"))
        assertTrue(message, message.contains("Выберите другой диапазон"))
        assertFalse(message, message.contains("Свободно"))
    }

    @Test fun conflictKeepsTotalCountWhenServerTruncatesList() {
        val ports = JSONArray((1..20).map { 15000 + it })
        val message = portOperationMessage(PortOperation.CHECK,
            answer("failed", error("conflict").put("ports", ports).put("count", 25)))!!
        assertTrue(message, message.contains("15001"))
        assertTrue(message, message.contains("15020"))
        assertTrue(message, message.contains("и ещё 5"))
        assertTrue(message, message.contains("Всего конфликтов: 25"))
    }

    @Test fun reserveFailureShowsAvailableAndRequired() {
        for ((free, required) in listOf(40 to 512, 500 to 512)) {
            val message = portOperationMessage(PortOperation.CHECK,
                answer("failed", error("reserve").put("free", free).put("required", required)))!!
            assertTrue(message, message.contains("Свободно вне диапазона: $free"))
            assertTrue(message, message.contains("Требуется: $required"))
            assertTrue(message, message.contains("Уменьшите диапазон"))
        }
    }

    @Test fun stopRequiredExplainsManualNextStep() {
        val message = portOperationMessage(PortOperation.APPLY, answer("failed", error("stop_required")))!!
        assertTrue(message, message.contains("Остановить…"))
        assertTrue(message, message.contains("отдельное действие"))
        assertTrue(message, message.contains("автоматически служба не останавливается"))
        assertFalse(message, message.contains("server_stop"))
    }

    @Test fun checkedRangeReportsFreeAndRequired() {
        val reply = JSONObject().put("status", "checked").put("active", false)
            .put("free", 640).put("required", 512)
        val result = answer("succeeded", reply)
        assertEquals("Свободно вне диапазона: 640 · Требуется: 512",
            portOperationMessage(PortOperation.CHECK, result))
        assertTrue(portCheckAccepted(result))
    }

    @Test fun runningServiceBlocksApplyAndAddsStopInstruction() {
        val stopped = answer("succeeded", JSONObject().put("status", "checked").put("active", false)
            .put("free", 640).put("required", 512))
        assertTrue(portCheckAccepted(stopped))
        val running = answer("succeeded", JSONObject().put("status", "checked").put("active", true)
            .put("free", 640).put("required", 512))
        assertFalse(portCheckAccepted(running))
        val message = portOperationMessage(PortOperation.CHECK, running)!!
        assertTrue(message, message.contains("Свободно вне диапазона: 640"))
        assertTrue(message, message.contains("Требуется: 512"))
        assertTrue(message, message.contains("Служба MIGA работает"))
        assertTrue(message, message.contains("остановите"))
    }

    @Test fun applyRequiresSuccessfulOperationAndCompleteStrictReply() {
        val good = JSONObject().put("status", "checked").put("active", false)
            .put("free", 640).put("required", 512)
        assertTrue(portCheckAccepted(answer("succeeded", good)))
        assertFalse(portCheckAccepted(answer("failed", good)))
        val missingFree = JSONObject(good.toString())
        missingFree.remove("free")
        assertFalse(portCheckAccepted(answer("succeeded", missingFree)))
        val missingRequired = JSONObject(good.toString())
        missingRequired.remove("required")
        assertFalse(portCheckAccepted(answer("succeeded", missingRequired)))
        assertFalse(portCheckAccepted(answer("succeeded", JSONObject(good.toString())
            .put("free", 500).put("required", 512))))
        val boundary = answer("succeeded", JSONObject(good.toString()).put("free", 512).put("required", 512))
        assertTrue(portCheckAccepted(boundary))
        assertEquals("Свободно вне диапазона: 512 · Требуется: 512",
            portCheckMessage(portCheckResult(boundary)))
    }

    @Test fun applyRejectsWrongActiveAndReserveTypes() {
        val good = JSONObject().put("status", "checked").put("active", false)
            .put("free", 640).put("required", 512)
        for (badActive in listOf<Any>("false", "unknown", JSONObject.NULL)) {
            val reply = JSONObject(good.toString()).put("active", badActive)
            assertFalse("active=$badActive", portCheckAccepted(answer("succeeded", reply)))
            assertEquals("Проверка не пройдена: VPS не сообщил состояние службы.",
                portCheckMessage(portCheckResult(answer("succeeded", reply))))
        }
        val missingActive = JSONObject(good.toString())
        missingActive.remove("active")
        assertFalse(portCheckAccepted(answer("succeeded", missingActive)))
        assertEquals("Проверка не пройдена: VPS не сообщил состояние службы.",
            portCheckMessage(portCheckResult(answer("succeeded", missingActive))))
        for ((free, required) in listOf<Pair<Any, Any>>(
            "много" to 512, 640 to "много", JSONObject.NULL to 512, 640 to JSONObject.NULL, 640.5 to 512)) {
            val reply = JSONObject(good.toString()).put("free", free).put("required", required)
            assertFalse("free=$free required=$required", portCheckAccepted(answer("succeeded", reply)))
        }
        val unreadable = answer("succeeded", JSONObject(good.toString()).put("free", "много"))
        assertEquals("Проверка не пройдена: VPS не сообщил свободный резерв и требуемое число портов.",
            portCheckMessage(portCheckResult(unreadable)))
    }

    @Test fun invalidActiveInPortReadIsUnknownNotStopped() {
        val pending = portSnapshot(JSONObject().put("status", "pending")
            .put("active", "unknown").put("backup", "/etc/miga/.miga-control-ports.journal"))
        assertTrue(pending is PortSnapshot.Pending)
        assertNull((pending as PortSnapshot.Pending).active)

        val digest = "a".repeat(64)
        val loaded = portSnapshot(JSONObject().put("status", "loaded")
            .put("start", 16000).put("end", 16001).put("active", "unknown").put("digest", digest))
        assertTrue(loaded is PortSnapshot.Failed)

        assertNull(portActive(JSONObject().put("active", "unknown")))
        assertNull(portActive(JSONObject().put("active", JSONObject.NULL)))
        assertEquals(false, portActive(JSONObject().put("active", false)))
        assertEquals(true, portActive(JSONObject().put("active", true)))
    }

    @Test fun portSnapshotSeparatesLoadedPendingAndFailed() {
        val digest = "a".repeat(64)
        val loaded = portSnapshot(JSONObject().put("status", "loaded")
            .put("start", 16000).put("end", 16001).put("active", false)
            .put("canchange", true).put("digest", digest))
        assertTrue(loaded is PortSnapshot.Loaded)
        val range = loaded as PortSnapshot.Loaded
        assertEquals(16000, range.start)
        assertEquals(16001, range.end)
        assertEquals(digest, range.digest)

        val pending = portSnapshot(JSONObject().put("status", "pending")
            .put("active", true).put("backup", "/etc/miga/.miga-control-ports.journal"))
        assertTrue(pending is PortSnapshot.Pending)
        val pendingState = pending as PortSnapshot.Pending
        assertEquals(true, pendingState.active)
        assertTrue(pendingState.hasBackup)

        val failed = portSnapshot(JSONObject().put("status", "error").put("reason", "config"))
        assertTrue(failed is PortSnapshot.Failed)
        assertTrue((failed as PortSnapshot.Failed).message.contains("Конфигурация"))
    }

    @Test fun incompleteLoadedReplyNeverProducesRangeOrEditorData() {
        val digest = "a".repeat(64)
        assertTrue(portSnapshot(null) is PortSnapshot.Failed)
        assertTrue(portSnapshot(JSONObject().put("status", "loaded")
            .put("start", 16000).put("end", 16001).put("active", false)) is PortSnapshot.Failed)
        assertTrue(portSnapshot(JSONObject().put("status", "loaded")
            .put("start", 16000).put("end", 16001).put("active", false).put("digest", "short")) is PortSnapshot.Failed)
        assertTrue(portSnapshot(JSONObject().put("status", "loaded")
            .put("start", 16000).put("end", 16001).put("digest", digest)) is PortSnapshot.Failed)
        val nullActive = portSnapshot(JSONObject().put("status", "loaded")
            .put("start", 16000).put("end", 16001).put("active", JSONObject.NULL).put("digest", digest))
        assertTrue(nullActive is PortSnapshot.Failed)
        assertTrue(portSnapshot(JSONObject().put("status", "loaded")
            .put("start", 16000).put("active", false).put("digest", digest)) is PortSnapshot.Failed)
        assertTrue(portSnapshot(JSONObject().put("status", "other")) is PortSnapshot.Failed)
    }

    @Test fun rolledBackApplyIsNotReportedAsSuccess() {
        val message = portOperationMessage(PortOperation.APPLY,
            answer("succeeded", JSONObject().put("status", "rolled_back")))!!
        assertEquals("Новый диапазон не применён: прежний восстановлен.", message)
        assertNotEquals("Команда выполнена", message)
    }

    @Test fun failedRollbackHasCriticalText() {
        val message = portOperationMessage(PortOperation.APPLY,
            answer("succeeded", JSONObject().put("status", "rollback_failed")))!!
        assertTrue(message, message.contains("Не удалось вернуть прежний диапазон"))
        assertTrue(message, message.contains("Не запускайте службу"))
    }

    @Test fun unchangedAndRecoverResultsHaveTheirOwnTexts() {
        assertEquals("Диапазон не изменился.", portOperationMessage(PortOperation.APPLY,
            answer("succeeded", JSONObject().put("status", "unchanged"))))
        assertEquals("Порты восстановлены: возвращён прежний диапазон.", portOperationMessage(PortOperation.RECOVER,
            answer("succeeded", JSONObject().put("status", "rolled_back"))))
        assertEquals("Незавершённого обновления портов нет.", portOperationMessage(PortOperation.RECOVER,
            answer("succeeded", JSONObject().put("status", "nothing_to_recover"))))
    }

    @Test fun unknownErrorDoesNotLeakTechnicalReason() {
        val message = portOperationMessage(PortOperation.CHECK, answer("failed", error("unexpected_code")))!!
        assertEquals("Проверка не пройдена. Выберите другой диапазон.", message)
        assertFalse(message, message.contains("unexpected_code"))
    }

    @Test fun changedConfigAndWriteFailuresAreTranslated() {
        assertTrue(portFailureMessage(error("changed")).contains("Прочитайте порты заново"))
        assertTrue(portFailureMessage(error("write")).contains("Не удалось записать"))
        assertTrue(portFailureMessage(error("protocol")).contains("Обновите MIGA"))
    }
}
