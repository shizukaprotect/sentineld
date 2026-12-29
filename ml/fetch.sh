#!/bin/sh
# Fetches the training sources at the commits used, without their images and code.
# Usage: sh ml/fetch.sh FOLDER
set -eu
mkdir -p "$1"
cd "$1"

get() {   # repository commit pattern...
    name=$(echo "$1" | tr / _); url="https://github.com/$1"; commit=$2; shift 2
    [ -d "$name" ] && return
    git init -q "$name"
    git -C "$name" remote add origin "$url"
    git -C "$name" config remote.origin.promisor true
    git -C "$name" config remote.origin.partialclonefilter blob:none
    git -C "$name" sparse-checkout set --no-cone "/LICEN*" "/license*" "$@"
    git -C "$name" fetch -q --depth 1 --filter=blob:none origin "$commit"
    git -C "$name" checkout -q FETCH_HEAD
}

get swisskyrepo/PayloadsAllTheThings 22a2a5f0a3016efd5ecf83d77512d5db2d01ce0a '*/Intruder/*' '*/Intruders/*'
get danielmiessler/SecLists 19ed1ea63c55901410703d6529ff35adc03b5247 '/Fuzzing/Databases/*' '/Fuzzing/LFI/*' \
    '/Fuzzing/*.txt' '/Fuzzing/XSS/*' '/Fuzzing/User-Agents/software-name/*'
get EbookFoundation/free-programming-books 1a2398c1148cd7e04c66b5e6d1c75e89655ad90e '*.md'
get tldr-pages/tldr a1ee2fd1a2f3e68a99a0aa20444f57f0c4c0a054 '/pages/**' '/pages.tr/**' '/pages.es/**' \
    '/pages.fr/**' '/pages.de/**' '/pages.ar/**' '/pages.ru/**'
get laravel/docs e53aa7b71f4c66be6412ee2f7c64c09819a607b6 '*.md'
get reactjs/tr.react.dev 18584643b6aa739ef26bdc4efa01971e7fb79eae '/src/content/**/*.md'
get reactjs/es.react.dev e91a76a98e0291fd3ae2abeb3da31442981a77f1 '/src/content/**/*.md'
get vuejs/docs f66b5825d64a722ea6abc6eaae9974aa09c0c109 '/src/**/*.md'
get public-apis/public-apis 549fabe7ae8938968e2fe3786e621fd1a1ce77ff '/README.md'
get pallets/jinja b09c8735acaa4c2672efd24a254c417c161c0ded '/docs/**'
get rust-lang/book 0dc9b6b273e51160f839868c1b8287a4e4221cec '/src/**'
get django/django bb4be85f88aa6535bcebf2cf2f7ea5661d8b45b5 '/docs/**'
get github/gitignore 2dd7806f98e9d52e8568c52afe126c0721f38dcf '*.gitignore'
get lerocha/chinook-database 7f67772503d71ba90f19283c38e93923addb43fa '*Sqlite.sql' '*PostgreSql.sql' '*MySql.sql'
get joke2k/faker a96131c9f9cec3be92b137505c0a7fc70bc06fb7 '/faker/providers/**'
get monperrus/crawler-user-agents 61fa5a22b299345e130f0a09d4379961ac5f3793 '/*.json'
get github/docs 4810584fb4e8cbac9a162cda0bdcad0b35de0dea '/content/**/*.md'
get kubernetes/website 9a877df69b081db8d150fc81ac0a9447620ee7ae '/content/es/**/*.md'
get PolyAI-LDN/task-specific-datasets 57ec275d8078af65b7731c2a98be812d844a6d6b '/banking_data/*'
get clinc/oos-eval 828f8093932c8fe6ca7936c3d2e52903b1c523de '/data/data_full.json'
get octokit/webhooks aa80c24a3f55354465b8b1438d33dd5602956d0d '/payload-examples/api.github.com/*'
get ada-url/url-dataset ef7065196980ab7956bacc60b4bda663939f659c '/out.txt'
get ua-parser/uap-core 73e7340c3ed8055051607b296bf46ead7aa5f19e '/tests/*' '/test_resources/*'
