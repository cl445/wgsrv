use crate::Result;
use futures::{future, stream::TryStreamExt};
use ipnetwork::IpNetwork;
use rtnetlink::packet_route::route::RouteAttribute;
use rtnetlink::{IpVersion, LinkUnspec, LinkWireguard, RouteMessageBuilder};
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};

const NO_SUCH_DEVICE: i32 = 19;

#[tokio::main(flavor = "current_thread")]
pub async fn with_netlink_handle<F, Fut, R>(f: F) -> Result<R>
where
    F: FnOnce(rtnetlink::Handle) -> Fut,
    Fut: Future<Output = Result<R>>,
{
    let (connection, handle, _) = rtnetlink::new_connection()?;
    tokio::spawn(connection);
    f(handle).await
}

pub struct Interface<'a> {
    index: u32,
    handle: &'a rtnetlink::Handle,
}

fn map_netlink_error(e: rtnetlink::Error) -> crate::Error {
    match e {
        rtnetlink::Error::NetlinkError(e) => e.to_io().into(),
        rtnetlink::Error::UnexpectedMessage(_) => "Unexpected netlink message".into(),
        _ => e.into(),
    }
}

impl<'a> Interface<'a> {
    pub async fn find(name: &str, handle: &'a rtnetlink::Handle) -> Result<Option<Self>> {
        let mut links = handle.link().get().match_name(name.to_owned()).execute();
        match links.try_next().await {
            Ok(link) => Ok(link.map(|link| Self {
                index: link.header.index,
                handle,
            })),
            Err(rtnetlink::Error::NetlinkError(e))
                if e.to_io().raw_os_error() == Some(NO_SUCH_DEVICE) =>
            {
                Ok(None)
            }
            Err(e) => Err(map_netlink_error(e)),
        }
    }

    pub async fn find_or_create(name: &str, handle: &'a rtnetlink::Handle) -> Result<Self> {
        if let Some(interface) = Self::find(name, handle).await? {
            return Ok(interface);
        }
        handle
            .link()
            .add(LinkWireguard::new(name).build())
            .execute()
            .await
            .map_err(map_netlink_error)?;
        Self::find(name, handle)
            .await?
            .ok_or_else(|| "Link not found after creation".into())
    }

    pub async fn down(&self) -> Result<()> {
        self.handle
            .link()
            .change(LinkUnspec::new_with_index(self.index).down().build())
            .execute()
            .await
            .map_err(map_netlink_error)
    }

    pub async fn up(&self, mtu: Option<u32>) -> Result<()> {
        let mut link = LinkUnspec::new_with_index(self.index).up();
        if let Some(mtu) = mtu {
            link = link.mtu(mtu);
        }
        self.handle
            .link()
            .change(link.build())
            .execute()
            .await
            .map_err(map_netlink_error)
    }

    pub async fn delete_routes(&self) -> Result<()> {
        for version in [IpVersion::V4, IpVersion::V6] {
            let route = match version {
                IpVersion::V4 => RouteMessageBuilder::<Ipv4Addr>::new().build(),
                IpVersion::V6 => RouteMessageBuilder::<Ipv6Addr>::new().build(),
            };
            let routes = self
                .handle
                .route()
                .get(route)
                .execute()
                .try_filter(|route| {
                    future::ready(
                        route.attributes.iter().find_map(|attribute| {
                            if let RouteAttribute::Oif(iface) = attribute {
                                Some(*iface)
                            } else {
                                None
                            }
                        }) == Some(self.index),
                    )
                })
                .try_collect::<Vec<_>>()
                .await
                .map_err(map_netlink_error)?;
            for route in routes {
                self.handle
                    .route()
                    .del(route)
                    .execute()
                    .await
                    .map_err(map_netlink_error)?;
            }
        }
        Ok(())
    }

    pub async fn delete_addresses(&self) -> Result<()> {
        let addresses = self
            .handle
            .address()
            .get()
            .set_link_index_filter(self.index)
            .execute()
            .try_collect::<Vec<_>>()
            .await
            .map_err(map_netlink_error)?;
        for address in addresses {
            self.handle
                .address()
                .del(address)
                .execute()
                .await
                .map_err(map_netlink_error)?;
        }
        Ok(())
    }

    pub async fn add_address(&self, ipn: &IpNetwork) -> Result<()> {
        self.handle
            .address()
            .add(self.index, ipn.ip(), ipn.prefix())
            .execute()
            .await
            .map_err(map_netlink_error)
    }

    pub async fn clear(&self) -> Result<()> {
        self.delete_routes().await?;
        self.delete_addresses().await
    }

    pub async fn delete(&self) -> Result<()> {
        self.handle
            .link()
            .del(self.index)
            .execute()
            .await
            .map_err(map_netlink_error)
    }
}
