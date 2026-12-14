package com.aegis.android

import android.app.Application
import com.aegis.android.core.auth.AuthTokenProvider
import com.aegis.android.core.auth.DebugTokenAuthProvider
import com.aegis.android.core.cache.HostReputationCache
import com.aegis.android.core.config.SettingsRepository
import com.aegis.android.core.engine.LinkInspectionCoordinator
import com.aegis.android.core.engine.LocalRiskEngine
import com.aegis.android.core.network.AegisApiClient
import com.aegis.android.core.network.TransportInspector

class AegisApplication : Application() {

    lateinit var settingsRepository: SettingsRepository
        private set

    lateinit var authTokenProvider: AuthTokenProvider
        private set

    lateinit var hostCache: HostReputationCache
        private set

    lateinit var apiClient: AegisApiClient
        private set

    lateinit var coordinator: LinkInspectionCoordinator
        private set

    override fun onCreate() {
        super.onCreate()
        settingsRepository = SettingsRepository.create(this)
        authTokenProvider = DebugTokenAuthProvider {
            settingsRepository.load().debugBearerToken
        }
        hostCache = HostReputationCache.createAndroid(this)
        apiClient = AegisApiClient(
            baseUrlSupplier = { settingsRepository.load().baseUrl },
            authTokenProvider = authTokenProvider,
        )
        coordinator = LinkInspectionCoordinator(
            localRiskEngine = LocalRiskEngine(),
            hostCache = hostCache,
            apiClient = apiClient,
            transportInspector = TransportInspector(),
        )
    }
}
