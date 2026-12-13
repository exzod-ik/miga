package org.miga.android

internal open class AdministrationError(val code: String) : Exception()
internal class AdministrationPreflightError(code: String) : AdministrationError(code)
