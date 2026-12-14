package com.aegis.android.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.aegis.android.AegisApplication
import com.aegis.android.core.cache.HostReputationCache
import com.aegis.android.core.config.AegisSettings
import com.aegis.android.core.config.SettingsRepository
import com.aegis.android.core.engine.LinkInspectionCoordinator
import com.aegis.android.core.model.Action
import com.aegis.android.core.model.InspectionReport
import com.aegis.android.core.model.LinkIntakeSource
import com.aegis.android.core.model.PublicScanState
import com.aegis.android.core.network.AegisApiClient
import com.aegis.android.core.network.ApiResult
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

sealed interface ActiveScreen {
    data object Home : ActiveScreen
    data object QrScanner : ActiveScreen
    data object Inspecting : ActiveScreen
    data class VerdictView(val report: InspectionReport) : ActiveScreen
    data class HardenedBrowser(
        val url: String,
        val host: String,
        val jsEnabled: Boolean,
    ) : ActiveScreen
}

data class AegisUiState(
    val settings: AegisSettings = AegisSettings(),
    val screen: ActiveScreen = ActiveScreen.Home,
    val urlInput: String = "",
    val backendHealthy: Boolean? = null,
    val backendStatusText: String = "Not checked",
    val isDefaultBrowser: Boolean = false,
    val showSettingsDialog: Boolean = false,
    val showDeepIntelConfirm: Boolean = false,
    val showPublicScanConfirm: Boolean = false,
    val actionMessage: String? = null,
    val isBusyAction: Boolean = false,
)

class AegisViewModel(
    private val settingsRepository: SettingsRepository,
    private val hostCache: HostReputationCache,
    private val apiClient: AegisApiClient,
    private val coordinator: LinkInspectionCoordinator,
) : ViewModel() {

    private val _uiState = MutableStateFlow(AegisUiState(settings = settingsRepository.load()))
    val uiState: StateFlow<AegisUiState> = _uiState.asStateFlow()

    private var scanPollingJob: Job? = null

    init {
        refreshBackendHealth()
    }

    fun updateDefaultBrowserStatus(held: Boolean) {
        _uiState.update { it.copy(isDefaultBrowser = held) }
    }

    fun updateUrlInput(value: String) {
        _uiState.update { it.copy(urlInput = value) }
    }

    fun openQrScanner() {
        _uiState.update { it.copy(screen = ActiveScreen.QrScanner, actionMessage = null) }
    }

    fun returnHome() {
        scanPollingJob?.cancel()
        _uiState.update {
            it.copy(
                screen = ActiveScreen.Home,
                showDeepIntelConfirm = false,
                showPublicScanConfirm = false,
                actionMessage = null,
            )
        }
    }

    fun toggleSettingsDialog(show: Boolean) {
        _uiState.update { it.copy(showSettingsDialog = show) }
    }

    fun saveSettings(updated: AegisSettings) {
        settingsRepository.save(updated)
        _uiState.update { it.copy(settings = updated, showSettingsDialog = false) }
        refreshBackendHealth()
    }

    fun clearLocalCache() {
        hostCache.clearAll()
        _uiState.update { it.copy(actionMessage = "Cleared local encrypted host reputation cache.") }
    }

    fun clearActionMessage() {
        _uiState.update { it.copy(actionMessage = null) }
    }

    fun refreshBackendHealth() {
        viewModelScope.launch {
            _uiState.update { it.copy(backendHealthy = null, backendStatusText = "Checking...") }
            when (val res = apiClient.health()) {
                is ApiResult.Success -> _uiState.update {
                    it.copy(
                        backendHealthy = res.data.status == "ok",
                        backendStatusText = "Connected (v${res.data.version})",
                    )
                }
                is ApiResult.Failure -> _uiState.update {
                    it.copy(
                        backendHealthy = false,
                        backendStatusText = "Offline (${res.errorCode})",
                    )
                }
                else -> _uiState.update {
                    it.copy(backendHealthy = false, backendStatusText = "Unavailable")
                }
            }
        }
    }

    fun inspectUrl(rawText: String, source: LinkIntakeSource, bypassCache: Boolean = false) {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return
        scanPollingJob?.cancel()
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    urlInput = if (source == LinkIntakeSource.MANUAL_INPUT) rawText else it.urlInput,
                    screen = ActiveScreen.Inspecting,
                    actionMessage = null,
                )
            }
            val report = coordinator.inspect(
                rawInput = trimmed,
                intakeSource = source,
                enableProbe = _uiState.value.settings.enableRedirectAndTlsProbe,
                bypassCache = bypassCache,
            )
            _uiState.update { it.copy(screen = ActiveScreen.VerdictView(report)) }
        }
    }

    fun expandBitly() {
        val current = (_uiState.value.screen as? ActiveScreen.VerdictView)?.report ?: return
        val code = current.bitlyCode ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusyAction = true) }
            val updated = coordinator.expandBitlyAndInspect(
                bitlyCode = code,
                intakeSource = current.intakeSource,
                enableProbe = _uiState.value.settings.enableRedirectAndTlsProbe,
            )
            _uiState.update { it.copy(screen = ActiveScreen.VerdictView(updated), isBusyAction = false) }
        }
    }

    fun requestDeepUrlIntelConfirm(show: Boolean) {
        _uiState.update { it.copy(showDeepIntelConfirm = show) }
    }

    fun confirmDeepUrlIntel() {
        val current = (_uiState.value.screen as? ActiveScreen.VerdictView)?.report ?: return
        _uiState.update { it.copy(showDeepIntelConfirm = false, isBusyAction = true) }
        viewModelScope.launch {
            val updated = coordinator.runDeepUrlIntelligence(current)
            _uiState.update { it.copy(screen = ActiveScreen.VerdictView(updated), isBusyAction = false) }
        }
    }

    fun requestPublicScanConfirm(show: Boolean) {
        _uiState.update { it.copy(showPublicScanConfirm = show) }
    }

    fun confirmPublicRootScan() {
        val current = (_uiState.value.screen as? ActiveScreen.VerdictView)?.report ?: return
        _uiState.update { it.copy(showPublicScanConfirm = false, isBusyAction = true) }
        scanPollingJob?.cancel()
        scanPollingJob = viewModelScope.launch {
            val initial = coordinator.submitPublicRootScan(current.asciiHost)
            updateScanState(initial)
            _uiState.update { it.copy(isBusyAction = false) }

            var state = initial
            var polls = 0
            while (state.status == "PENDING" && polls < 30) {
                val activeTicket = state.ticket ?: break
                delay(20_000L)
                polls++
                state = coordinator.pollPublicRootScan(current.asciiHost, activeTicket)
                updateScanState(state)
            }
        }
    }

    fun openHardenedWebView(report: InspectionReport) {
        _uiState.update {
            it.copy(
                screen = ActiveScreen.HardenedBrowser(
                    url = report.sanitizedUrl,
                    host = report.asciiHost,
                    // Restrict JS by default on WARN links
                    jsEnabled = report.action == Action.CONTINUE_CHECKS,
                ),
            )
        }
    }

    fun reportActionMessage(msg: String) {
        _uiState.update { it.copy(actionMessage = msg) }
    }

    private fun updateScanState(scanState: PublicScanState) {
        _uiState.update { state ->
            val currentScreen = state.screen as? ActiveScreen.VerdictView ?: return@update state
            val currentReport = currentScreen.report
            val updatedAction = if (scanState.signal == "MALICIOUS") Action.BLOCK else currentReport.action
            val updatedReport = currentReport.copy(
                action = updatedAction,
                publicScan = scanState,
            )
            state.copy(screen = ActiveScreen.VerdictView(updatedReport))
        }
    }

    companion object {
        fun factory(app: AegisApplication): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T {
                    return AegisViewModel(
                        settingsRepository = app.settingsRepository,
                        hostCache = app.hostCache,
                        apiClient = app.apiClient,
                        coordinator = app.coordinator,
                    ) as T
                }
            }
    }
}
