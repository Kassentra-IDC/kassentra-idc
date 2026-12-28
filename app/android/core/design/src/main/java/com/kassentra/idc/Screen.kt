package com.kassentra.idc

import com.kassentra.idc.core.design.R

/** Destinations of the app. The title of every screen is a string resource of the chosen language. */
enum class Screen(val titleRes: Int) {
    Home(R.string.common_nav_home),
    Donate(R.string.donate_title),
    Terminal(R.string.common_nav_terminal),
    Code(R.string.common_nav_editor),
    Files(R.string.common_nav_files),
    More(R.string.common_nav_more),
    Devices(R.string.common_nav_devices),
    Monitor(R.string.common_nav_monitor),
    Tasks(R.string.common_nav_tasks),
    Settings(R.string.common_nav_settings),
    Idc(R.string.common_nav_ai_access),
    Keys(R.string.common_nav_ssh_keys),
    Machines(R.string.common_nav_machines),
    Help(R.string.common_nav_help),
    About(R.string.common_nav_about),
    Prompts(R.string.common_nav_prompts),
    Passwords(R.string.common_nav_passwords),
    TroubleReport(R.string.report_trouble_title),
    UserReports(R.string.report_author_title),
    Repair(R.string.common_nav_master),
}
