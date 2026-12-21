import argparse
import subprocess
import sys
import os
import json
import time
import requests

# Pulp API/CLI credentials passed as ENV variables
PULP_API_URL = os.getenv("PULP_API_URL", "")
PULP_CI_USERNAME = os.getenv("PULP_CI_USERNAME", "")
PULP_CI_PASSWORD = os.getenv("PULP_CI_PASSWORD", "")
PULP_CMD_VENV = os.getenv("PULP_CMD_VENV", "")
PULP_API_AUTH = requests.auth.HTTPBasicAuth(PULP_CI_USERNAME, PULP_CI_PASSWORD)
PULP_API_HEADERS = {"Content-Type": "application/json"}
# Legacy DEB values for each suite release file (instead of default ones Label: null, Origin: Pulp 3)
PULP_DEB_RELEASE_ORIGIN = "PowerDNS"
PULP_DEB_RELEASE_LABEL = "PowerDNS"


def run_pulp_cmd(cmd):
    """
    Executes pulp cli commands <pulp_cmd_prefix> + <cmd>. Retries up
    to 3 times in case of a temporary error
    """

    PULP_CMD = f'{PULP_CMD_VENV} --base-url {PULP_API_URL} --username {PULP_CI_USERNAME} --password {PULP_CI_PASSWORD}'

    max_attempts = 3
    attempts = 0
    while attempts < max_attempts:
        try:
            print(f"CMD: pulp {cmd}")
            res = subprocess.run(
                f"{PULP_CMD} {cmd}",
                shell = True,
                capture_output = True,
                check = True,
                text = True,
                timeout = 1800
            )
            return res.stdout
        except subprocess.CalledProcessError as e:
            attempts += 1
            if attempts == max_attempts:
                print(f"::error::Pulp command failed: {e.stderr.strip()}")
                sys.exit(1)
            print(f"::error::Pulp command failed: {e.stderr.strip()}. Retrying...")
            time.sleep(5)
        except subprocess.TimeoutExpired as e:
            print(f"::error::Pulp command timeout: {e.stderr.strip()}")
            sys.exit(1)


def get_pulp_output_attribute(output, attribute):
    try:
        data = json.loads(output)
        value = data.get(attribute)
        return value.strip() if isinstance(value, str) else value
    except json.JSONDecodeError as e:
        print(f"::error::Pulp output {output} not parseable: {e}")
        sys.exit(1)
    except KeyError:
        print(f"::error::Attribute {attribute} not found in {output}")
        sys.exit(1)


def get_pulp_repository(repo_name, repo_type):
    """
    Returns repository JSON data requested via API
    """

    api_types = {
        "file": "file/file",
        "deb": "deb/apt",
        "rpm": "rpm/rpm"
    }

    url = PULP_API_URL + f"/pulp/api/v3/repositories/{api_types[repo_type]}/"
    params_json = {"name": repo_name}

    try:
        res = requests.get(
            url, auth=PULP_API_AUTH, headers=PULP_API_HEADERS, params=params_json
        )
        res.raise_for_status()
    except requests.exceptions.HTTPError as e:
        print(f"::error::Error fetching repository {repo_name}: {e.response.text}")
        sys.exit(1)

    # there should be only one repository with repo_name of repo_type
    if res.json().get("count") != 1:
        print(f"::error::Repository {repo_name} of type {repo_type} not found")
        sys.exit(1)

    return res.json().get("results")[0]


def create_deb_release_content(content_type, payload_json):
    url = PULP_API_URL + f"/pulp/api/v3/content/deb/{content_type}/"

    try:
        res = requests.post(
            url, auth=PULP_API_AUTH, headers=PULP_API_HEADERS, json=payload_json
        )
        res.raise_for_status()
    except requests.exceptions.HTTPError as e:
        print(f"::error::Error creating {content_type}: {e.response.text}")
        sys.exit(1)

    return res.json()


def get_deb_release_content_href(content_type, params_json):
    url = PULP_API_URL + f"/pulp/api/v3/content/deb/{content_type}/"

    try:
        res = requests.get(
            url, auth=PULP_API_AUTH, headers=PULP_API_HEADERS, params=params_json
        )
        res.raise_for_status()
    except requests.exceptions.HTTPError as e:
        print(f"::error::Error fetching {content_type}: {e.response.text}")
        sys.exit(1)

    if res.json().get("count") > 0:
        # return first result only
        return res.json().get("results")[0]["pulp_href"]
    else:
        return False


def pulp_upload_file_packages_by_folder(repo_names, source, destination_path):
    """
    Uploads files in a repo of type file in 2 steps: first uploads
    the artifact whithout a type and the creates file object on a
    specific path
    """
    repo_names = list(dict.fromkeys(repo_names))
    content_hrefs = []

    for root, dirs, files in os.walk(source):
        for file in files:
            full_path = os.path.join(root, file)
            # First upload file as an artifact
            cmd = f"file content upload --file {full_path} --relative-path {destination_path}/{file} --chunk-size 500MB"
            content = run_pulp_cmd(cmd)
            content_href = get_pulp_output_attribute(content, "pulp_href")

            if content_href not in content_hrefs:
                content_hrefs.append(content_href)

    if not content_hrefs:
        print(f"::error::No File content found in {source}")
        sys.exit(1)

    for repo in repo_names:
        repository = get_pulp_repository(repo, "file")
        repository_href = repository.get("pulp_href")
        pulp_repository_modify(repository_href, content_hrefs)


def pulp_create_publication(repo_name, repo_type):
    extra_args = " --checksum-type sha256" if repo_type == "rpm" else ""
    cmd = f"{repo_type} publication create --repository {repo_name}{extra_args}"
    run_pulp_cmd(cmd)


def pulp_repository_modify(repository_href, add_content_units):
    """
    This function updates a repository in Pulp by calling the modify API and
    passing as arguments the list of content units to be added and "overwrite" set to False
    so a new upload attempt of the same file does not modify the object in Pulp
    """

    modify_repository_url = PULP_API_URL + repository_href + "modify/"

    try:
        res = requests.post(
            modify_repository_url,
            auth=PULP_API_AUTH,
            headers=PULP_API_HEADERS,
            json={"add_content_units": add_content_units, "overwrite": False},
        )
        res.raise_for_status()
    except requests.exceptions.HTTPError as e:
        print(f"::error::Error adding content to repository {repository_href}: {e.response.text}")
        sys.exit(1)

    task_href = res.json().get("task")
    if not is_pulp_task_completed(task_href):
        print(
            f"::error::Error adding content to repository {repository_href}. Task: {task_href}"
        )
        sys.exit(1)

def pulp_upload_rpm_packages_by_folder(repo_names, source):
    """
    All packages located in "source" are uploaded as a Content object without indicating a repository
    Packages are assigned to one or more rpm repositories defined in "repo_names"
    """
    repo_names = list(dict.fromkeys(repo_names))
    content_hrefs = []

    for root, dirs, files in os.walk(source):
        for file in files:
            if file.endswith(".rpm"):
                full_path = os.path.join(root, file)
                # Set chunk size to 500MB to avoid creating an "upload" instead of a file. Required for signing RPMs.
                cmd = f"rpm content -t package upload --file {full_path} --chunk-size 500MB"
                content = run_pulp_cmd(cmd)

                # Check that chunk size was not exceeded so a package object is returned instead of a content object
                content_href = get_pulp_output_attribute(content, "pulp_href")
                if not content_href or "/content/rpm/packages/" not in content_href:
                    print(
                        f"::error::Error retrieving rpm package_href from: {content}"
                    )
                    sys.exit(1)

                if content_href not in content_hrefs:
                    content_hrefs.append(content_href)

    if not content_hrefs:
        print(f"::error::No rpm packages found in {source}")
        sys.exit(1)

    for repo in repo_names:
        repository = get_pulp_repository(repo, "rpm")
        repository_href = repository.get("pulp_href")
        pulp_repository_modify(repository_href, content_hrefs)


def get_pulp_task(task_href):
    """
    Returns task JSON data requested via API
    """

    url = PULP_API_URL + task_href

    try:
        res = requests.get(
            url, auth=PULP_API_AUTH, headers=PULP_API_HEADERS
        )
        res.raise_for_status()
    except requests.exceptions.HTTPError as e:
        print(f"::error::Error fetching task {task_href}: {e.response.text}")
        sys.exit(1)

    return res.json()


def is_pulp_task_completed(task_href):
    """
    This function waits <max_wait_time> for a task in Pulp to be completed
    and returns True. Otherwhise returns False
    """

    check_interval = 0.5
    max_check_interval = 15
    max_wait_time = 1200
    # Task states still in progress: https://github.com/pulp/pulpcore/blob/main/pulpcore/constants.py#L48
    task_state_in_progress = ["waiting", "running", "canceling"]

    target_time = time.monotonic() + max_wait_time

    while True:
        task = get_pulp_task(task_href)
        task_state = task.get("state")

        if task_state == "completed":
            return True

        # Exit if the task is not completed and is no longer in progress
        if task_state not in task_state_in_progress:
            task_error = task.get("error")
            print(f"::error::Task {task_href} is in state {task_state}: {task_error}")
            return False

        remaining_time = target_time - time.monotonic()
        if remaining_time <= 0:
            return False

        time.sleep(min(check_interval, remaining_time))
        check_interval = min(check_interval * 2, max_check_interval)


def get_pulp_task_result(task_href):
    """
    This function returns a dictionary with the result of the created component of a task
    """

    if not is_pulp_task_completed(task_href):
        print(
            f"::error::Error fetching task result. Task {task_href} is not in state <completed>"
        )
        sys.exit(1)

    task = get_pulp_task(task_href)
    task_result = task.get("result")

    return task_result


def pulp_upload_deb_packages_by_folder(repo_names, distribution_name, source):
    """
    This function uploads .deb packages to a Pulp deb repository. Done in 2 steps: first, it
    uploads the content without a repository associated and creating also the object associating the
    package to a release (release_component + release_architecture + package_release_component) that
    references a APT distribution i.e. noble-auth-50), and then adds all objects
    to the repository in batch mode to avoid blocking the resource in case of simultaneous uploads
    """
    repo_names = list(dict.fromkeys(repo_names))

    packages = []
    release_components = []
    release_architectures = []
    package_release_components = []
    rc_href = False
    architectures = []

    for root, dirs, files in os.walk(source):
        for file in files:
            if file.endswith(".deb"):
                full_path = os.path.join(root, file)
                cmd = f"deb content upload --file {full_path} --chunk-size 500MB"

                content = run_pulp_cmd(cmd)
                content_href = get_pulp_output_attribute(content, "pulp_href")
                content_architecture = get_pulp_output_attribute(content, "architecture")

                # Create the release component only the first time
                if not rc_href:
                    # Check is a new release component needs to be created
                    rc_data = {
                        "component": "main",
                        "distribution": distribution_name
                    }
                    rc_href = get_deb_release_content_href("release_components", rc_data)

                    if not rc_href:
                        res_rc = create_deb_release_content("release_components", rc_data)
                        # The result of creating a release_component is not the actual object but a task_href
                        task_href = res_rc.get("task")
                        rc = get_pulp_task_result(task_href)
                        rc_href = rc.get("pulp_href").strip()

                    release_components.append(rc_href)

                # Check a content architecture only once
                if content_architecture not in architectures:
                    ra_data = {
                        "architecture": content_architecture,
                        "distribution": distribution_name
                    }

                    ra_href = get_deb_release_content_href("release_architectures", ra_data)

                    if not ra_href:
                        res_ra = create_deb_release_content("release_architectures", ra_data)
                        # The result of creating a release_architecture is not the actual object but a task_href
                        task_href = res_ra.get("task")
                        ra = get_pulp_task_result(task_href)
                        ra_href = ra.get("pulp_href").strip()

                    architectures.append(content_architecture)
                    release_architectures.append(ra_href)

                # Check is a new package release component needs to be created
                prc_data = {
                    "package": content_href,
                    "release_component": rc_href
                }

                prc_href = get_deb_release_content_href("package_release_components", prc_data)

                if not prc_href:
                    prc = create_deb_release_content("package_release_components", prc_data)
                    prc_href = prc.get("pulp_href")

                packages.append(content_href)
                package_release_components.append(prc_href)

    if not packages:
        print(f"::error::No deb packages found in {source}")
        sys.exit(1)

    # available attributes: https://pulpproject.org/pulp_deb/restapi/#tag/Content:-Releases/operation/content_deb_releases_create
    # suite is needed and cannot be skipped
    release_data = {
        "codename": distribution_name,
        "suite": distribution_name,
        "distribution": distribution_name,
        "origin": PULP_DEB_RELEASE_ORIGIN,
        "label": PULP_DEB_RELEASE_LABEL
    }

    release_href = get_deb_release_content_href("releases", release_data)

    if not release_href:
        res_release = create_deb_release_content("releases", release_data)
        # The result of creating a release is not the actual object but a task_href
        task_href = res_release.get("task")
        release = get_pulp_task_result(task_href)
        release_href = release.get("pulp_href").strip()

    # the modify API call expects a list of hrefs
    releases = [release_href]

    # Add all upload packages to each repository
    for repo in repo_names:
        repository = get_pulp_repository(repo, "deb")
        repository_href = repository.get("pulp_href")

        pulp_repository_modify(
            repository_href,
            packages
            + release_components
            + release_architectures
            + package_release_components
            + releases,
        )


def main():
    parser = argparse.ArgumentParser(description="Pulp CLI wrapper")
    parser.add_argument(
        "--command",
        required=True,
        choices=["upload-packages", "create-publication"],
        help="Operation to perform [upload-packages|create-publication]",
    )
    parser.add_argument(
        "--repo_type",
        required=True,
        choices=["rpm", "deb", "file"],
        help="Type of the repository [rpm|deb|file]",
    )
    parser.add_argument(
        "--repo_name",
        required=True,
        help="Name of the repository. One or more space-separated names may be given",
    )
    parser.add_argument(
        "--distribution_name",
        required=False,
        help="Name of the distribution in Pulp. Only needed for upload-packages + repo_type deb",
    )
    parser.add_argument(
        "--source",
        required=False,
        help="Absolute path where the packages can be found. Mandatory for upload-packages",
    )
    parser.add_argument(
        "--destination_path",
        required=False,
        help="Path inside the Pulp distribution where the file will be uploaded. Only needed for upload-packages + repo_type file",
    )

    args = parser.parse_args()

    if args.command == "upload-packages" and not args.source:
        parser.error("--source is mandatory for upload-packages")

    repo_names = args.repo_name.split()

    if not repo_names:
        parser.error("--repo_name is mandatory")

    match (args.command, args.repo_type):
        case ("upload-packages", "rpm"):
            pulp_upload_rpm_packages_by_folder(repo_names, args.source)
        case ("upload-packages", "deb"):
            if not args.distribution_name:
                parser.error(
                    "--distribution_name is mandatory for upload-packages + repo_type deb"
                )
            pulp_upload_deb_packages_by_folder(
                repo_names, args.distribution_name, args.source
            )
        case ("upload-packages", "file"):
            if not args.destination_path:
                parser.error(
                    "--destination_path is mandatory for upload-packages + repo_type file"
                )
            pulp_upload_file_packages_by_folder(
                repo_names, args.source, args.destination_path
            )
        case ("create-publication", repo_type):
            for repo_name in repo_names:
                pulp_create_publication(repo_name, repo_type)
        case _:
            print(f"::error::Wrong arg values: command={args.command}, repo_type={args.repo_type}")
            sys.exit(1)


if __name__ == "__main__":
    main()
